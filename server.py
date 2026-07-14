#!/usr/bin/env python3
"""MCP server exposing a scan_evtx tool that wraps the Hayabusa CLI."""
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import urllib.request
import uuid
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Optional

import yaml
from mcp.server.fastmcp import FastMCP

# FastMCP registers tools via the @mcp.tool() decorator below and handles the
# MCP protocol (stdio transport, schema generation from type hints) for us.
mcp = FastMCP("hayabusa")

# The five severity names Hayabusa's own --min-level CLI flag accepts. Used to
# validate the min_severity argument callers pass in.
SEVERITY_LEVELS = ["informational", "low", "medium", "high", "critical"]

# Hayabusa's JSON output abbreviates "informational" to "info", and can also emit
# "emergency" (ranked above critical) even though it isn't a selectable min_severity
# value. This rank table maps every real value we've seen to a comparable integer,
# so post-scan filtering (below) works regardless of which spelling Hayabusa used.
SEVERITY_RANK = {
    "informational": 0, "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
    "emergency": 5,
}

# Directory this script lives in — used to build paths that work no matter what
# the current working directory is when the server is launched.
PROJECT_DIR = Path(__file__).resolve().parent

# This project's own curated Sigma rules and ATT&CK mappings — distinct from
# the ~5000 rules bundled inside the Hayabusa binary's own directory (which
# get_hayabusa_rules/scan_evtx's rule_filter read via find_hayabusa() instead).
PROJECT_RULES_DIR = PROJECT_DIR / "rules"
PROJECT_MAPPINGS_DIR = PROJECT_DIR / "mappings"

# Environment-specific knowledge (hosts/services/baselines) — gives detections
# and coverage analysis real-world context (is a technique's usual target even
# present here, what's actually at stake, what "normal" looks like). Kept
# separate from rules/mappings since it's operational/site data, not detection
# logic, and expected to change independently and more often.
PROJECT_ENVIRONMENT_DIR = PROJECT_DIR / "environment"

# Past investigation case files — closes the loop from "what can we detect" back
# to "what have we actually seen", so a technique's coverage can be weighed
# against real incident history for it (or the lack of any).
PROJECT_INVESTIGATIONS_DIR = PROJECT_DIR / "investigations"

# Official MITRE ATT&CK Enterprise technique data (STIX 2.1 bundle), used to
# enrich detection://attack/techniques/{technique_id} with real technique
# names/descriptions. It's a ~50MB download, so it's cached to disk on first
# use rather than re-fetched on every server start.
ATTACK_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
ATTACK_STIX_CACHE_PATH = PROJECT_DIR / "attack-data" / "enterprise-attack.json"

# The fields scan_evtx keeps when output_format="summary" — enough to triage a
# detection (what fired, where, when) without the full Details/ExtraFieldInfo
# payload that makes "full" output large.
SUMMARY_FIELDS = ["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID"]


def default_hayabusa_path():
    """Look for the Hayabusa binary in the ./hayabusa/ folder next to this script.

    Checks the plain name first (./hayabusa/hayabusa or hayabusa.exe), then falls
    back to globbing for the version-suffixed filename that download_hayabusa.py
    actually extracts (e.g. hayabusa-3.10.0-win-x64.exe). Returns None if nothing
    is found there.
    """
    hayabusa_dir = PROJECT_DIR / "hayabusa"
    exe_name = "hayabusa.exe" if platform.system() == "Windows" else "hayabusa"
    candidate = hayabusa_dir / exe_name
    if candidate.is_file():
        return candidate

    if hayabusa_dir.is_dir():
        # Real downloads are named like "hayabusa-3.10.0-win-x64.exe", not "hayabusa.exe"
        pattern = "hayabusa*.exe" if platform.system() == "Windows" else "hayabusa-*"
        matches = [p for p in hayabusa_dir.glob(pattern) if p.is_file()]
        if matches:
            return matches[0]

    return None


def find_hayabusa():
    """Resolve the Hayabusa binary to use, trying several locations in order:

    1. HAYABUSA_PATH env var, if set (either a direct file path or a name on PATH)
    2. ./hayabusa/ next to this script (see default_hayabusa_path)
    3. A bare "hayabusa" found on the system PATH

    Returns a Path, or None if no binary could be found anywhere.
    """
    env_path = os.environ.get("HAYABUSA_PATH")
    if env_path:
        resolved = shutil.which(env_path) or (env_path if Path(env_path).is_file() else None)
        if resolved:
            return Path(resolved)

    default = default_hayabusa_path()
    if default:
        return default

    which = shutil.which("hayabusa")
    return Path(which) if which else None


@mcp.tool()
def scan_evtx(
    evtx_path: str,
    min_severity: str = "medium",
    rule_filter: str = "",
    output_format: str = "summary",
    max_results: Optional[int] = None,
) -> str:
    """Scan an EVTX file with Hayabusa and return severity-filtered detections as formatted JSON.

    Args:
        evtx_path: Path to a single .evtx file to scan.
        min_severity: Minimum severity to include (informational, low, medium, high, critical).
        rule_filter: Case-insensitive substring matched against each rule's title, id,
            log source category, and tags (e.g. "lateral" or "mimikatz") — only rules
            that match are loaded, so this also narrows what Hayabusa actually scans
            with, not just what's returned. Empty string (default) runs every rule.
        output_format: "summary" (default) returns only Timestamp/RuleTitle/Level/
            Computer/Channel/EventID per detection; "full" returns every field
            Hayabusa produces (Details, ExtraFieldInfo, RuleID, RecordID, etc).
        max_results: Maximum number of detections to return. None (default) returns
            all matches.
    """
    # Validate the requested severity/format before doing any work, so a typo
    # fails fast with a helpful message instead of silently matching nothing.
    if min_severity not in SEVERITY_LEVELS:
        return json.dumps({
            "error": f"invalid min_severity {min_severity!r}",
            "valid_levels": SEVERITY_LEVELS,
        }, indent=2)

    if output_format not in ("summary", "full"):
        return json.dumps({
            "error": f"invalid output_format {output_format!r}",
            "valid_formats": ["summary", "full"],
        }, indent=2)

    if max_results is not None and max_results < 1:
        return json.dumps({"error": "max_results must be a positive integer"}, indent=2)

    # Resolve to an absolute path immediately. A relative path would otherwise be
    # interpreted correctly here (against our own cwd) but incorrectly by Hayabusa
    # itself, since we run it with cwd set to Hayabusa's own directory below.
    path = Path(evtx_path).resolve()
    if not path.is_file():
        return json.dumps({"error": f"file not found: {evtx_path}"}, indent=2)

    # Locate the Hayabusa binary; bail out with a helpful hint if we can't find one.
    hayabusa_bin = find_hayabusa()
    if hayabusa_bin is None:
        return json.dumps({
            "error": "hayabusa binary not found",
            "hint": (
                "expected ./hayabusa/hayabusa(.exe) — run download_hayabusa.py, "
                "or set HAYABUSA_PATH, or put hayabusa on PATH"
            ),
        }, indent=2)

    hayabusa_dir = hayabusa_bin.resolve().parent

    # Hayabusa writes failures like "Failed to open evtx file" only to its own
    # ./logs/errorlog-*.log (relative to its own directory), not stdout/stderr,
    # and still exits 0 in that case. So we snapshot which error log files exist
    # before running, and compare after, to detect a failure that this specific
    # run produced (rather than misreading it as "clean, no detections").
    log_dir = hayabusa_dir / "logs"
    logs_before = set(log_dir.glob("errorlog-*.log")) if log_dir.is_dir() else set()

    # Run the scan with output written to a temp file that gets cleaned up automatically.
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_dir_path = Path(tmp_dir)
        output_path = tmp_dir_path / "results.jsonl"

        # rule_filter narrows which rules Hayabusa actually loads, rather than just
        # filtering detections afterward — Hayabusa has no built-in substring-on-title
        # flag (verified against --help: only --include-tag/--include-category/etc,
        # all exact-match), so we reuse get_hayabusa_rules' own keyword-matching logic
        # to pick matching rule files, copy just those into a scratch directory
        # (preserving their subdirectory layout, since some rule filenames repeat
        # across categories), and point Hayabusa's -r at that instead of its default
        # ./rules.
        rules_arg = None
        if rule_filter.strip():
            rules_dir = hayabusa_dir / "rules"
            keyword_lower = rule_filter.lower().strip()
            matched = [
                r for r in _load_all_rules(rules_dir)
                if keyword_lower in " ".join(
                    [r["title"], r["id"], r["category"], r["source"], *r["tags"]]
                ).lower()
            ]
            if not matched:
                return json.dumps({
                    "error": f"no rules matched rule_filter {rule_filter!r}",
                }, indent=2)

            filtered_rules_dir = tmp_dir_path / "rules"
            for rule in matched:
                src = rules_dir / rule["path"]
                dest = filtered_rules_dir / rule["path"]
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest)
            rules_arg = filtered_rules_dir

        cmd = [
            str(hayabusa_bin),
            "json-timeline",
            "-f", str(path),
            "-o", str(output_path),
            "-L",  # JSONL output — one JSON object per line (not -J, which means JSON-input)
            "-U",  # UTC timestamps
            "-q",  # quiet: suppress interactive banner/progress noise
            "-w",  # no-wizard: don't ask interactive questions, would hang a subprocess call
        ]
        if rules_arg is not None:
            cmd += ["-r", str(rules_arg)]

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600,
                # Hayabusa's default -r/-c rule paths are relative to its own
                # directory, not the caller's, so run it from there.
                cwd=str(hayabusa_dir),
            )
        except subprocess.TimeoutExpired:
            return json.dumps({"error": "hayabusa scan timed out"}, indent=2)
        except OSError as e:
            return json.dumps({"error": f"failed to execute hayabusa: {e}"}, indent=2)

        # A non-zero exit code means Hayabusa itself reported a hard failure.
        if proc.returncode != 0:
            return json.dumps({
                "error": "hayabusa exited with a non-zero status",
                "returncode": proc.returncode,
                "stderr": proc.stderr.strip(),
            }, indent=2)

        # Check whether this run created a new error log entry (see comment above)
        # and treat a locked/inaccessible evtx file as a hard error rather than an
        # empty (but "successful") result.
        logs_after = set(log_dir.glob("errorlog-*.log")) if log_dir.is_dir() else set()
        new_logs = logs_after - logs_before
        if new_logs:
            log_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in new_logs)
            if "Failed to open evtx file" in log_text:
                return json.dumps({
                    "error": "hayabusa failed to open the evtx file (locked or inaccessible?)",
                    "detail": log_text.strip(),
                }, indent=2)

        if not output_path.exists():
            return json.dumps({"error": "hayabusa reported success but produced no output file"}, indent=2)

        # Read back the JSONL output file, one JSON object per line, skipping any
        # blank or malformed lines rather than failing the whole scan on them.
        all_detections = []
        with open(output_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    all_detections.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        # tmp_dir (and output_path inside it) is deleted automatically here, on
        # exiting the `with` block.

    # Filter detections by severity ourselves, rather than relying solely on
    # Hayabusa's own -m/--min-level flag, so all the filtering logic lives in
    # one place and a single scan can serve any min_severity value.
    min_rank = SEVERITY_RANK[min_severity]
    filtered = [d for d in all_detections if SEVERITY_RANK.get(d.get("Level"), -1) >= min_rank]
    total_detections = len(filtered)

    limited = filtered[:max_results] if max_results is not None else filtered
    if output_format == "summary":
        limited = [{field: d.get(field) for field in SUMMARY_FIELDS} for d in limited]

    return json.dumps({
        "evtx_path": str(path),
        "min_severity": min_severity,
        "rule_filter": rule_filter or None,
        "output_format": output_format,
        "total_detections": total_detections,
        "returned": len(limited),
        "truncated": total_detections > len(limited),
        "detections": limited,
    }, indent=2)


# yaml.CSafeLoader uses the libyaml C extension and is much faster than the pure-
# Python yaml.safe_load default — matters here since we parse ~5000 rule files.
# Falls back to the pure-Python SafeLoader if libyaml isn't available on a given
# machine (functionally identical, just slower).
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

# Cache of parsed rule metadata, keyed by rules directory path, populated on
# first use. Rule files don't change during a server's lifetime, and parsing
# ~5000 YAML files takes several seconds, so we only want to pay that cost once
# per process rather than on every get_hayabusa_rules() call.
_RULES_CACHE = {}


def _load_all_rules(rules_dir):
    """Parse every *.yml rule file under rules_dir into a list of metadata dicts.

    Cached in _RULES_CACHE after the first call for a given rules_dir.
    """
    cache_key = str(rules_dir)
    if cache_key in _RULES_CACHE:
        return _RULES_CACHE[cache_key]

    all_rules = []
    for rule_path in rules_dir.rglob("*.yml"):
        # The rules/ folder is itself a git checkout — skip its .git internals.
        if ".git" in rule_path.parts:
            continue

        try:
            with open(rule_path, encoding="utf-8") as f:
                rule = yaml.load(f, Loader=_YAML_LOADER)
        except yaml.YAMLError:
            # Skip any rule file that doesn't parse rather than failing the
            # whole listing over one bad file.
            continue

        if not isinstance(rule, dict):
            continue

        logsource = rule.get("logsource") or {}
        tags = rule.get("tags") or []
        if not isinstance(tags, list):
            tags = [str(tags)]

        all_rules.append({
            "title": rule.get("title") or "",
            "id": rule.get("id") or "",
            "level": rule.get("level") or "",
            "status": rule.get("status") or "",
            # Different rules use "category" or "service" to describe their log
            # source (e.g. "process_creation" vs "application") — take whichever is set.
            "category": logsource.get("category") or logsource.get("service") or "",
            "tags": tags,
            "source": rule.get("ruletype") or "",
            "path": str(rule_path.relative_to(rules_dir)),
        })

    _RULES_CACHE[cache_key] = all_rules
    return all_rules


@mcp.tool()
def get_hayabusa_rules(keyword: str = "", limit: int = 50) -> str:
    """List available Hayabusa detection rules, optionally filtered by keyword.

    Useful for exploring what Hayabusa can detect before running a scan — e.g.
    a keyword of "credential" surfaces rules tagged with MITRE ATT&CK
    credential-access techniques.

    Args:
        keyword: Case-insensitive substring matched against each rule's title,
            id, tags, and log source category. Empty string matches every rule.
        limit: Maximum number of matching rules to return (default 50, capped
            at 500) — there are ~5000 rule files total, so an unfiltered or
            broad query still needs a cap to stay a manageable response size.
    """
    # Rules ship inside Hayabusa's own directory (./hayabusa/rules/), not
    # somewhere we control, so we need to find Hayabusa first either way.
    hayabusa_bin = find_hayabusa()
    if hayabusa_bin is None:
        return json.dumps({
            "error": "hayabusa binary not found",
            "hint": (
                "expected ./hayabusa/hayabusa(.exe) — run download_hayabusa.py, "
                "or set HAYABUSA_PATH, or put hayabusa on PATH"
            ),
        }, indent=2)

    rules_dir = hayabusa_bin.resolve().parent / "rules"
    if not rules_dir.is_dir():
        return json.dumps({"error": f"rules directory not found: {rules_dir}"}, indent=2)

    # Clamp limit to a sane range so a caller passing 0, a negative number, or
    # an enormous number can't produce an empty or unreasonably huge response.
    limit = min(max(limit, 1), 500)
    keyword_lower = keyword.lower().strip()

    all_rules = _load_all_rules(rules_dir)
    total_parsed = len(all_rules)

    matched = []
    for rule in all_rules:
        if keyword_lower:
            haystack = " ".join([
                rule["title"], rule["id"], rule["category"], rule["source"], *rule["tags"],
            ]).lower()
            if keyword_lower not in haystack:
                continue

        # rule is already in exactly the shape we want to return — see
        # _load_all_rules — so no need to rebuild it here.
        matched.append(rule)

    # Sort highest-severity first (SEVERITY_RANK.get(..., -1) so an unrecognized
    # or missing level sorts last), then alphabetically — makes the most
    # actionable rules easiest to spot when a keyword matches many rules.
    matched.sort(key=lambda r: (-SEVERITY_RANK.get(r["level"], -1), r["title"]))

    total_matches = len(matched)
    return json.dumps({
        "keyword": keyword,
        "total_rules_scanned": total_parsed,
        "total_matches": total_matches,
        "returned": min(total_matches, limit),
        "truncated": total_matches > limit,
        "rules": matched[:limit],
    }, indent=2)


# Cache of parsed mapping metadata from mappings/, populated on first use.
# Same rationale as _RULES_CACHE: mapping files don't change during a server's
# lifetime, so we only want to parse them once per process.
_MAPPINGS_CACHE = None


def _load_all_mappings():
    """Parse every *.yml file under mappings/ into a list of technique-mapping dicts.

    Cached in _MAPPINGS_CACHE after the first call. Each rule reference within a
    mapping gets an "exists" flag added (whether rules/<path> actually resolves
    to a real file), so a broken technique->rule link is visible to callers
    instead of silently pointing nowhere.
    """
    global _MAPPINGS_CACHE
    if _MAPPINGS_CACHE is not None:
        return _MAPPINGS_CACHE

    mappings = []
    if PROJECT_MAPPINGS_DIR.is_dir():
        for path in sorted(PROJECT_MAPPINGS_DIR.glob("*.yml")):
            try:
                with open(path, encoding="utf-8") as f:
                    data = yaml.load(f, Loader=_YAML_LOADER)
            except yaml.YAMLError:
                continue
            if not isinstance(data, dict):
                continue

            rules = data.get("rules") or []
            for rule in rules:
                rule_path = rule.get("path")
                rule["exists"] = bool(rule_path) and (PROJECT_DIR / rule_path).is_file()

            mappings.append({
                "technique_id": data.get("technique_id") or path.stem,
                "name": data.get("name") or "",
                "tactic": data.get("tactic") or "",
                "description": (data.get("description") or "").strip(),
                "rules": rules,
                "path": str(path.relative_to(PROJECT_DIR)),
            })

    _MAPPINGS_CACHE = mappings
    return mappings


def _resolve_within(base_dir, relative_name):
    """Resolve relative_name against base_dir and ensure it doesn't escape it.

    Used by the detection://rules/{rule_name} resource below, where rule_name
    comes from the MCP client — without this check, something like
    "../server.py" would resolve outside rules/ and let a caller read
    arbitrary files off disk. Returns the resolved Path, or None if it escapes
    base_dir.
    """
    base = base_dir.resolve()
    candidate = (base_dir / relative_name).resolve()
    if candidate != base and base not in candidate.parents:
        return None
    return candidate


@mcp.resource("detection://rules")
def list_project_rules() -> str:
    """Browsable listing of this project's own curated Sigma rules (rules/),
    as opposed to the ~5000 bundled inside the Hayabusa binary's directory."""
    rules = _load_all_rules(PROJECT_RULES_DIR)
    return json.dumps(rules, indent=2)


@mcp.resource("detection://rules/{rule_name}")
def read_project_rule(rule_name: str) -> str:
    """Raw YAML content of a single project-authored Sigma rule from rules/.

    rule_name matches the rule's filename, with or without the .yml suffix
    (e.g. "credential_dumping_lsass_access" or "credential_dumping_lsass_access.yml").
    """
    candidates = [rule_name] if rule_name.endswith(".yml") else [rule_name, f"{rule_name}.yml"]
    for name in candidates:
        path = _resolve_within(PROJECT_RULES_DIR, name)
        if path is None:
            raise ValueError(f"invalid rule name: {rule_name!r}")
        if path.is_file():
            return path.read_text(encoding="utf-8")
    raise FileNotFoundError(f"rule not found: {rule_name}")


@mcp.resource("detection://rules/by-technique/{technique_id}")
def list_rules_by_technique(technique_id: str) -> str:
    """List rules from rules/ tagged with a given ATT&CK technique ID (e.g. "T1003.001").

    Matches each rule's own Sigma "tags" field directly (an "attack.<technique_id>"
    tag, lowercased) rather than going through mappings/ — this reflects exactly
    what's tagged in rules/ itself.
    """
    tag = f"attack.{technique_id.strip().lower()}"
    matches = [
        r for r in _load_all_rules(PROJECT_RULES_DIR)
        if tag in [t.lower() for t in r["tags"]]
    ]
    return json.dumps({
        "technique_id": technique_id.strip().upper(),
        "total_matches": len(matches),
        "rules": matches,
    }, indent=2)


# Cache of parsed ATT&CK technique data, keyed by technique ID (e.g. "T1003.001"),
# populated on first use. Separate from ATTACK_STIX_CACHE_PATH's on-disk cache
# of the raw bundle: this is the in-memory, already-parsed form for the life
# of the server process.
_ATTACK_TECHNIQUES_CACHE = None


def _load_attack_techniques():
    """Load MITRE ATT&CK Enterprise technique name/description/tactics, keyed
    by technique ID (e.g. "T1003.001").

    Uses the on-disk cache at ATTACK_STIX_CACHE_PATH if present; otherwise
    downloads the STIX bundle from ATTACK_STIX_URL and writes it there before
    parsing, so the ~50MB download only happens once across server restarts.
    Revoked/deprecated technique entries are skipped since they're no longer
    part of the current matrix.
    """
    global _ATTACK_TECHNIQUES_CACHE
    if _ATTACK_TECHNIQUES_CACHE is not None:
        return _ATTACK_TECHNIQUES_CACHE

    if ATTACK_STIX_CACHE_PATH.is_file():
        raw = ATTACK_STIX_CACHE_PATH.read_bytes()
    else:
        req = urllib.request.Request(ATTACK_STIX_URL, headers={"User-Agent": "mcp-hayabusa"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
        ATTACK_STIX_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        ATTACK_STIX_CACHE_PATH.write_bytes(raw)

    bundle = json.loads(raw)

    techniques = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        technique_id = next(
            (ref.get("external_id") for ref in obj.get("external_references", [])
             if ref.get("source_name") == "mitre-attack"),
            None,
        )
        if not technique_id:
            continue

        tactics = sorted({
            phase.get("phase_name") for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        })

        techniques[technique_id.upper()] = {
            "technique_id": technique_id.upper(),
            "name": obj.get("name") or "",
            "description": (obj.get("description") or "").strip(),
            "tactics": tactics,
        }

    _ATTACK_TECHNIQUES_CACHE = techniques
    return techniques


def _coverage_for_technique(tid, all_rules):
    """Classify rules/ coverage for a single ATT&CK technique ID.

    Matches each rule's Sigma "tags" field against an "attack.<technique_id>"
    tag (lowercased). Returns (detecting_rules, coverage) where coverage is:
      - "gap": no rule in rules/ tags this technique
      - "partial": only medium/low/informational rule(s) tag it
      - "covered": at least one high/critical rule tags it

    Shared by the detection://attack/techniques/{technique_id} resource and
    the analyze_coverage tool, so both apply the same coverage definition.
    """
    tag = f"attack.{tid.lower()}"
    detecting_rules = [r for r in all_rules if tag in [t.lower() for t in r["tags"]]]

    if not detecting_rules:
        coverage = "gap"
    elif any(SEVERITY_RANK.get(r["level"], -1) >= SEVERITY_RANK["high"] for r in detecting_rules):
        coverage = "covered"
    else:
        coverage = "partial"

    return detecting_rules, coverage


@mcp.resource("detection://attack/techniques/{technique_id}")
def get_attack_technique(technique_id: str) -> str:
    """ATT&CK technique detail merged with our own Sigma-rule coverage.

    Combines the official MITRE ATT&CK technique name/description/tactics
    (from the enterprise-attack STIX bundle) with which rules/ rules tag that
    technique (via an "attack.<technique_id>" Sigma tag) and a coverage
    assessment:
      - "gap": no rule in rules/ tags this technique
      - "partial": only medium/low/informational rule(s) tag it
      - "covered": at least one high/critical rule tags it
    """
    tid = technique_id.strip().upper()
    technique = _load_attack_techniques().get(tid)
    if technique is None:
        raise FileNotFoundError(f"unknown ATT&CK technique: {technique_id}")

    detecting_rules, coverage = _coverage_for_technique(tid, _load_all_rules(PROJECT_RULES_DIR))

    return json.dumps({
        **technique,
        "detecting_rules": detecting_rules,
        "coverage": coverage,
    }, indent=2)


@mcp.resource("mappings://list")
def list_mappings() -> str:
    """Browsable listing of every ATT&CK technique->rule mapping tracked in mappings/."""
    return json.dumps(_load_all_mappings(), indent=2)


@mcp.resource("mappings://{technique_id}")
def read_mapping(technique_id: str) -> str:
    """Detail for a single ATT&CK technique's mapping (e.g. "T1003.001")."""
    tid = technique_id.strip().upper()
    match = next(
        (m for m in _load_all_mappings() if m["technique_id"].upper() == tid),
        None,
    )
    if match is None:
        raise FileNotFoundError(f"no mapping found for technique {technique_id}")
    return json.dumps(match, indent=2)


def _load_environment_file(filename):
    """Load a single environment/*.yml file as parsed YAML, or None if it's
    missing/empty/unparseable.

    Deliberately not cached like _RULES_CACHE/_MAPPINGS_CACHE: these files are
    small (no ~5000-file parse cost to amortize) and are operational data
    someone may plausibly hand-edit between calls in the same server session
    (e.g. after onboarding a new host), so every call re-reads from disk.
    """
    path = PROJECT_ENVIRONMENT_DIR / filename
    if not path.is_file():
        return None
    try:
        with open(path, encoding="utf-8") as f:
            data = yaml.load(f, Loader=_YAML_LOADER)
    except yaml.YAMLError:
        return None
    return data if isinstance(data, dict) else None


@mcp.resource("detection://environment/hosts")
def list_environment_hosts() -> str:
    """Known hosts and their roles in this environment (environment/hosts.yml).

    Context for judging a detection's significance — e.g. a LSASS-access
    detection on a host with role "domain_controller" is a very different
    situation than the same detection on a role "workstation" host.
    """
    data = _load_environment_file("hosts.yml")
    if data is None:
        return json.dumps({
            "hosts": [],
            "note": "environment/hosts.yml not found or empty — nothing tracked yet",
        }, indent=2)
    return json.dumps(data, indent=2)


@mcp.resource("detection://environment/services")
def list_environment_services() -> str:
    """Critical services in this environment and what's at stake if compromised
    (environment/services.yml).

    Context for prioritizing coverage gaps — a gap that maps onto a critical
    service's host matters more than the same gap on a low-criticality one.
    """
    data = _load_environment_file("services.yml")
    if data is None:
        return json.dumps({
            "services": [],
            "note": "environment/services.yml not found or empty — nothing tracked yet",
        }, indent=2)
    return json.dumps(data, indent=2)


@mcp.resource("detection://environment/baselines")
def list_environment_baselines() -> str:
    """Normal-behavior baselines for this environment (environment/baselines.yml).

    What "expected" looks like here, so a detection (or a manual scan_evtx
    finding) can be judged against real local context instead of in isolation
    — e.g. whether a given remote-access tool or off-hours admin logon is
    actually anomalous for this environment, not just in general.
    """
    data = _load_environment_file("baselines.yml")
    if data is None:
        return json.dumps({
            "baselines": [],
            "note": "environment/baselines.yml not found or empty — nothing tracked yet",
        }, indent=2)
    return json.dumps(data, indent=2)


# Cache of parsed investigation case records from investigations/, populated on
# first use. Same rationale as _RULES_CACHE/_MAPPINGS_CACHE: case files are
# historical records, not something expected to change mid-session, so parsing
# only needs to happen once per server process.
_INVESTIGATIONS_CACHE = None


def _load_all_investigations():
    """Parse every *.yml file under investigations/ into a list of full case
    records (each dict is the file's own fields plus a normalized "techniques"
    list and a "path" back to the source file). Cached in _INVESTIGATIONS_CACHE
    after the first call.
    """
    global _INVESTIGATIONS_CACHE
    if _INVESTIGATIONS_CACHE is not None:
        return _INVESTIGATIONS_CACHE

    cases = []
    if PROJECT_INVESTIGATIONS_DIR.is_dir():
        for path in sorted(PROJECT_INVESTIGATIONS_DIR.glob("*.yml")):
            try:
                with open(path, encoding="utf-8") as f:
                    data = yaml.load(f, Loader=_YAML_LOADER)
            except yaml.YAMLError:
                continue
            if not isinstance(data, dict):
                continue

            techniques = data.get("techniques") or []
            if not isinstance(techniques, list):
                techniques = [str(techniques)]

            data["techniques"] = techniques
            data.setdefault("case_id", path.stem)
            data["path"] = str(path.relative_to(PROJECT_DIR))
            cases.append(data)

    _INVESTIGATIONS_CACHE = cases
    return cases


def _investigation_summary(case):
    """Trim a full case record down to listing-friendly fields — drops the
    verbose timeline/lessons_learned/references so the index resource stays
    skimmable; full detail is available via detection://investigations/{case_id}.
    """
    return {
        "case_id": case.get("case_id"),
        "title": case.get("title") or "",
        "date": case.get("date") or "",
        "status": case.get("status") or "",
        "severity": case.get("severity") or "",
        "techniques": case.get("techniques") or [],
        "hosts": case.get("hosts") or [],
        "summary": (case.get("summary") or "").strip(),
        "path": case.get("path"),
    }


@mcp.resource("detection://investigations")
def list_investigations() -> str:
    """Browsable index of past investigation cases (investigations/*.yml).

    Each entry is a summary (title/date/status/severity/techniques/hosts/
    summary) — see detection://investigations/{case_id} for the full record
    including timeline and lessons_learned.
    """
    cases = _load_all_investigations()
    return json.dumps([_investigation_summary(c) for c in cases], indent=2)


@mcp.resource("detection://investigations/{case_id}")
def read_investigation(case_id: str) -> str:
    """Full detail for a single past investigation case, including its timeline,
    outcome, and lessons_learned.

    case_id matches the case's own "case_id" field (e.g. "CASE-2026-0001"),
    matched case-insensitively — not necessarily the filename, though by
    convention they're the same.
    """
    cid = case_id.strip().upper()
    match = next(
        (c for c in _load_all_investigations() if str(c.get("case_id", "")).upper() == cid),
        None,
    )
    if match is None:
        raise FileNotFoundError(f"no investigation found for case_id {case_id!r}")
    return json.dumps(match, indent=2)


@mcp.resource("detection://investigations/by-technique/{tid}")
def list_investigations_by_technique(tid: str) -> str:
    """Past investigation cases that involved a given ATT&CK technique ID
    (e.g. "T1003.001").

    Ties detection coverage back to real incident history for that technique —
    a "covered" technique with no cases here has never actually fired/been
    investigated (or hasn't been logged yet), while one with several cases,
    especially false_positive ones, may need its rule tuned rather than trusted
    as-is.
    """
    technique_id = tid.strip().upper()
    matches = [
        _investigation_summary(c) for c in _load_all_investigations()
        if technique_id in [str(t).upper() for t in (c.get("techniques") or [])]
    ]
    return json.dumps({
        "technique_id": technique_id,
        "total_matches": len(matches),
        "cases": matches,
    }, indent=2)


@mcp.tool()
def get_detection_coverage(technique_id: str = "") -> str:
    """Query ATT&CK technique detection coverage tracked in this project's mappings/.

    Args:
        technique_id: A specific ATT&CK technique ID to look up, e.g. "T1003.001".
            Empty string (default) returns an overview of every technique
            currently tracked in mappings/, with how many rules cover each.

    Note: this only reflects techniques that have been explicitly mapped in
    mappings/ so far, not the full ATT&CK matrix — an "unmapped" result means
    "not yet tracked here", not necessarily "undetectable".
    """
    mappings = _load_all_mappings()

    if technique_id.strip():
        tid = technique_id.strip().upper()
        match = next((m for m in mappings if m["technique_id"].upper() == tid), None)
        if match is None:
            return json.dumps({
                "technique_id": tid,
                "tracked": False,
                "covered": False,
                "note": "no mapping tracked for this technique in mappings/",
            }, indent=2)
        return json.dumps({
            **match,
            "tracked": True,
            "covered": any(r.get("exists") for r in match["rules"]),
        }, indent=2)

    overview = [
        {
            "technique_id": m["technique_id"],
            "name": m["name"],
            "tactic": m["tactic"],
            "rule_count": len(m["rules"]),
            "covered": any(r.get("exists") for r in m["rules"]),
        }
        for m in mappings
    ]
    return json.dumps({
        "total_techniques_tracked": len(overview),
        "techniques": overview,
    }, indent=2)


# Matches a bare ATT&CK technique ID, with or without a sub-technique suffix
# (e.g. "T1003" or "T1003.001") — used by analyze_coverage to tell a technique
# query apart from a tactic-name query.
_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


@mcp.tool()
def analyze_coverage(target: str) -> str:
    """Analyze ATT&CK detection coverage for a technique ID or a tactic name.

    Combines this project's own rules/ (matched via their "attack.<technique_id>"
    Sigma tags) with the *full* official ATT&CK Enterprise technique matrix
    (the enterprise-attack STIX bundle), so gaps are visible even for
    techniques nobody has written a rule/mapping for yet. This is broader than
    get_detection_coverage, which only reports on techniques already tracked
    in mappings/ — a technique missing from mappings/ isn't distinguishable
    there from one that's genuinely undetectable, whereas here it shows up as
    an explicit "gap" alongside every other technique in scope.

    Args:
        target: Either an ATT&CK technique ID (e.g. "T1003.001" for a single
            technique, or a parent like "T1003" to include all its
            sub-techniques), or a tactic name (e.g. "credential-access",
            "Lateral Movement" — case and spacing insensitive).

    Coverage per technique is one of:
      - "gap": no rule in rules/ tags this technique
      - "partial": only medium/low/informational rule(s) tag it
      - "covered": at least one high/critical rule tags it
    """
    target = target.strip()
    if not target:
        return json.dumps({"error": "target must be an ATT&CK technique ID or tactic name"}, indent=2)

    all_techniques = _load_attack_techniques()
    all_rules = _load_all_rules(PROJECT_RULES_DIR)

    upper = target.upper()
    if _TECHNIQUE_ID_RE.match(upper):
        # Include the technique itself (if it's a real ID) plus any sub-techniques
        # nested under it, so querying a parent like "T1003" reports the whole family.
        ids = [upper] if upper in all_techniques else []
        ids += sorted(tid for tid in all_techniques if tid != upper and tid.startswith(upper + "."))
        if not ids:
            return json.dumps({"error": f"unknown ATT&CK technique: {target}"}, indent=2)

        techniques = []
        for tid in ids:
            technique = all_techniques[tid]
            detecting_rules, coverage = _coverage_for_technique(tid, all_rules)
            techniques.append({
                "technique_id": tid,
                "name": technique["name"],
                "tactics": technique["tactics"],
                "coverage": coverage,
                "rule_count": len(detecting_rules),
                "rules": detecting_rules,
            })

        counts = Counter(t["coverage"] for t in techniques)
        return json.dumps({
            "query": target,
            "query_type": "technique",
            "total_techniques": len(techniques),
            "covered": counts.get("covered", 0),
            "partial": counts.get("partial", 0),
            "gap": counts.get("gap", 0),
            "techniques": techniques,
        }, indent=2)

    # Otherwise treat target as a tactic name (e.g. "Credential Access" -> "credential-access").
    tactic = re.sub(r"[\s_]+", "-", target.lower())
    matching_ids = sorted(tid for tid, t in all_techniques.items() if tactic in t["tactics"])
    if not matching_ids:
        valid_tactics = sorted({t for tech in all_techniques.values() for t in tech["tactics"]})
        return json.dumps({
            "error": f"{target!r} isn't a known ATT&CK technique ID or tactic name",
            "valid_tactics": valid_tactics,
        }, indent=2)

    techniques = []
    for tid in matching_ids:
        technique = all_techniques[tid]
        detecting_rules, coverage = _coverage_for_technique(tid, all_rules)
        techniques.append({
            "technique_id": tid,
            "name": technique["name"],
            "coverage": coverage,
            "rule_count": len(detecting_rules),
            "rule_titles": [r["title"] for r in detecting_rules],
        })

    counts = Counter(t["coverage"] for t in techniques)
    covered_or_partial = counts.get("covered", 0) + counts.get("partial", 0)
    return json.dumps({
        "query": target,
        "query_type": "tactic",
        "tactic": tactic,
        "total_techniques": len(techniques),
        "covered": counts.get("covered", 0),
        "partial": counts.get("partial", 0),
        "gap": counts.get("gap", 0),
        "coverage_pct": round(100 * covered_or_partial / len(techniques), 1),
        "techniques": techniques,
    }, indent=2)


# Heuristic keyword -> likely-log-source hints, used by suggest_rule to turn an
# ATT&CK technique's name/description into a concrete starting point (which
# Windows event source would actually observe this behavior). The official
# ATT&CK STIX bundle we cache doesn't carry structured data-source fields (they
# moved to separate x-mitre-data-component objects/relationships in newer STIX
# versions, which we don't parse), so this substring match over the technique's
# own text is a deliberately simple stand-in rather than a claim of precision —
# it's meant to save an analyst a first lookup, not replace their judgement.
_DETECTION_HINTS = [
    (["scheduled task", "scheduled job", "schtasks", "at.exe", "cron"], {
        "logsource_category": "process_creation",
        "signals": ["Security EventID 4698 (Scheduled Task Created)",
                    "Sysmon EventID 1 (ProcessCreate: schtasks.exe / at.exe command line)"],
    }),
    (["service", "service control manager", "sc.exe", "sc create"], {
        "logsource_category": "system",
        "signals": ["Security EventID 4697 (Service Installed)",
                    "System EventID 7045 (Service Installed)"],
    }),
    (["registry"], {
        "logsource_category": "registry_event",
        "signals": ["Sysmon EventID 12/13/14 (RegistryEvent Create/Set/Rename)"],
    }),
    (["named pipe"], {
        "logsource_category": "pipe_created",
        "signals": ["Sysmon EventID 17/18 (PipeEvent Created/Connected)"],
    }),
    (["dynamic-link library", "dll", "module load", "image load"], {
        "logsource_category": "image_load",
        "signals": ["Sysmon EventID 7 (ImageLoad)"],
    }),
    (["process injection", "remote thread", "createremotethread", "process hollowing"], {
        "logsource_category": "create_remote_thread",
        "signals": ["Sysmon EventID 8 (CreateRemoteThread)", "Sysmon EventID 10 (ProcessAccess)"],
    }),
    (["lsass", "process memory", "credential dump"], {
        "logsource_category": "process_access",
        "signals": ["Sysmon EventID 10 (ProcessAccess targeting lsass.exe)"],
    }),
    (["network connection", "command and control", "exfiltrat", " c2 "], {
        "logsource_category": "network_connection",
        "signals": ["Sysmon EventID 3 (NetworkConnect)", "Firewall/proxy logs"],
    }),
    (["domain name system", " dns"], {
        "logsource_category": "dns_query",
        "signals": ["Sysmon EventID 22 (DNSEvent)"],
    }),
    (["file creation", "dropped", "written to disk", "download"], {
        "logsource_category": "file_event",
        "signals": ["Sysmon EventID 11 (FileCreate)"],
    }),
    (["powershell", "script block"], {
        "logsource_category": "ps_script",
        "signals": ["PowerShell EventID 4104 (ScriptBlockLogging)", "PowerShell EventID 4103 (ModuleLogging)"],
    }),
    (["logon", "authenticat", "brute force", "password spray"], {
        "logsource_category": "security",
        "signals": ["Security EventID 4624/4625 (Logon/Logon Failure)",
                    "Security EventID 4768/4769 (Kerberos TGT/TGS Request)"],
    }),
    (["active directory", "domain controller", "replicat"], {
        "logsource_category": "security",
        "signals": ["Security EventID 4662 (Directory Service Access)",
                    "Security EventID 5136 (Directory Service Object Modified)"],
    }),
    (["windows management instrumentation", "wmi"], {
        "logsource_category": "wmi_event",
        "signals": ["Sysmon EventID 19/20/21 (WmiEvent)"],
    }),
]

# Fallback hint when no keyword above matches the technique's name/description —
# process creation is the single most commonly logged/available signal, so it's
# the most defensible generic starting point.
_DEFAULT_DETECTION_HINT = {
    "logsource_category": "process_creation",
    "signals": ["Security EventID 4688 (Process Creation)", "Sysmon EventID 1 (ProcessCreate)"],
}


def _suggest_detection_approach(technique):
    """Heuristically suggest a log source/event signals for an ATT&CK technique,
    based on keyword matches against its name+description. See _DETECTION_HINTS."""
    haystack = f"{technique['name']} {technique['description']}".lower()

    scored = []
    for keywords, hint in _DETECTION_HINTS:
        score = sum(haystack.count(kw) for kw in keywords)
        if score > 0:
            scored.append((score, hint))
    scored.sort(key=lambda pair: -pair[0])

    if not scored:
        return {
            "logsource_category": _DEFAULT_DETECTION_HINT["logsource_category"],
            "signals": _DEFAULT_DETECTION_HINT["signals"],
            "rationale": "no specific keyword match — defaulting to process creation, "
                         "the most broadly available Windows signal",
        }

    best_hint = scored[0][1]
    # Merge signals from any other hints that scored just as high, so a technique
    # matching multiple keyword groups equally surfaces all of them, not just one.
    top_score = scored[0][0]
    signals = list(best_hint["signals"])
    for score, hint in scored[1:]:
        if score != top_score:
            break
        for s in hint["signals"]:
            if s not in signals:
                signals.append(s)

    return {
        "logsource_category": best_hint["logsource_category"],
        "signals": signals,
        "rationale": "matched from technique name/description keywords",
    }


def _slugify(text):
    """Lowercase, non-alphanumeric-to-underscore slug, used for rule filenames."""
    return re.sub(r"_+", "_", re.sub(r"[^a-z0-9]+", "_", text.lower())).strip("_")


def _build_rule_template(tid, technique, hint, tactic_primary):
    """Render a starter Sigma YAML rule for an ATT&CK technique gap.

    Follows the same field layout as this project's hand-authored rules/ files
    (title/id/status/description/references/author/date/tags/logsource/
    detection/falsepositives/level), but with the detection logic itself left
    as an explicit TODO — suggest_rule can point at a plausible log source, but
    filling in real field/value matches needs a human (or a follow-up call
    against real sample data).
    """
    desc_snippet = " ".join(technique["description"].split())[:400]
    if len(technique["description"]) > 400:
        desc_snippet += "..."

    signal_lines = "\n".join(f"    #   - {s}" for s in hint["signals"])
    tactics_str = ", ".join(technique["tactics"]) or "unknown"

    return f"""title: Suggested Detection - {technique['name']} ({tid})
id: {uuid.uuid4()}
status: experimental
description: >
  TODO: replace with a real description. Auto-suggested template for ATT&CK
  technique {tid} ({technique['name']}), tactic(s): {tactics_str}.
  Technique summary: {desc_snippet}
references:
  - https://attack.mitre.org/techniques/{tid.replace('.', '/')}/
author: mcp-hayabusa detection knowledge base (auto-suggested, needs review)
date: {date.today().strftime('%Y/%m/%d')}
tags:
  - attack.{tactic_primary}
  - attack.{tid.lower()}
logsource:
  product: windows
  category: {hint['logsource_category']}
detection:
  selection:
    # TODO: replace with concrete field/value matches — this is a stub, not a
    # working rule. Candidate signals for this technique:
{signal_lines}
  condition: selection
falsepositives:
  - Unknown — this is an auto-generated template; validate against real data before enabling.
level: medium
"""


@mcp.tool()
def suggest_rule(technique_id: str, create_template: bool = False) -> str:
    """Suggest a detection approach for an ATT&CK technique gap, and optionally
    scaffold a starter rule file in rules/.

    Checks existing coverage the same way analyze_coverage/get_attack_technique
    do (a rules/ rule tagged "attack.<technique_id>", ranked gap/partial/covered
    by severity). If the technique is already "covered" by a high/critical
    rule, reports that and stops — there's nothing to suggest. Otherwise
    ("gap" or "partial") it proposes a log source/event signals to build a
    detection around (heuristic, based on the technique's own name/description
    — a starting point, not a guarantee of the right approach).

    Args:
        technique_id: An ATT&CK technique ID, e.g. "T1003.002" or "T1558.001".
        create_template: If True, writes a starter Sigma YAML file into rules/
            (tags/references/logsource pre-filled, detection logic left as an
            explicit TODO for a human to complete). Won't overwrite an existing
            file at the computed path — reports the conflict instead. Default
            False (suggestion only, no write).
    """
    tid = technique_id.strip().upper()
    technique = _load_attack_techniques().get(tid)
    if technique is None:
        return json.dumps({"error": f"unknown ATT&CK technique: {technique_id}"}, indent=2)

    all_rules = _load_all_rules(PROJECT_RULES_DIR)
    detecting_rules, coverage = _coverage_for_technique(tid, all_rules)

    result = {
        "technique_id": tid,
        "name": technique["name"],
        "tactics": technique["tactics"],
        "coverage": coverage,
        "existing_rules": detecting_rules,
    }

    if coverage == "covered":
        result["note"] = "already covered by a high/critical rule in rules/ — no suggestion generated"
        result["template_created"] = False
        return json.dumps(result, indent=2)

    hint = _suggest_detection_approach(technique)
    result["suggested_approach"] = hint
    if coverage == "partial":
        result["note"] = (
            "only medium/low/informational rule(s) currently tag this technique — "
            "suggestion below is for a stronger/complementary rule"
        )

    if not create_template:
        result["template_created"] = False
        return json.dumps(result, indent=2)

    tactic_primary = technique["tactics"][0] if technique["tactics"] else "uncategorized"
    filename = f"{tactic_primary.replace('-', '_')}_{_slugify(technique['name'])}.yml"
    target_path = PROJECT_RULES_DIR / filename

    if target_path.exists():
        result["template_created"] = False
        result["template_error"] = f"rules/{filename} already exists — not overwriting"
        return json.dumps(result, indent=2)

    PROJECT_RULES_DIR.mkdir(parents=True, exist_ok=True)
    target_path.write_text(_build_rule_template(tid, technique, hint, tactic_primary), encoding="utf-8")

    # The new file must be visible to the next call in this process (e.g. a
    # follow-up analyze_coverage), so drop the cached listing for rules/ rather
    # than waiting for a server restart.
    _RULES_CACHE.pop(str(PROJECT_RULES_DIR), None)

    result["template_created"] = True
    result["template_path"] = str(target_path.relative_to(PROJECT_DIR))
    return json.dumps(result, indent=2)


if __name__ == "__main__":
    # mcp.run() starts the stdio-based MCP server loop and blocks until the
    # client disconnects (e.g. stdin closes).
    mcp.run()
