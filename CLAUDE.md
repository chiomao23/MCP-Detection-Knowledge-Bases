# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

An MCP server (`server.py`) built with the official Python `mcp` SDK's `FastMCP` (`mcp.server.fastmcp`). It wraps the [Hayabusa](https://github.com/Yamato-Security/hayabusa) CLI (a Sigma-based Windows EVTX threat-hunting/timeline tool) and also acts as a **detection engineering knowledge base** — Sigma rules, ATT&CK technique-to-rule mappings, environment context, and past-investigation history, all browsable as MCP resources and queryable via MCP tools.

Hayabusa itself is a separately-installed compiled binary, not a Python dependency — see `requirements.txt` for details and `find_hayabusa`/`default_hayabusa_path` in `server.py`.

**Tools** (`@mcp.tool()`):

- `scan_evtx` — run Hayabusa against a single EVTX file, severity-filtered
- `get_hayabusa_rules` — keyword-search Hayabusa's ~5000 bundled detection rules
- `get_detection_coverage` — look up ATT&CK coverage for techniques already tracked in `mappings/`
- `analyze_coverage` — broader coverage report for a technique ID *or tactic name*, across the full official ATT&CK matrix (not just what's already tracked in `mappings/`)
- `suggest_rule` — for a coverage gap, suggest a detection approach and optionally scaffold a starter Sigma rule into `rules/`

**Resources** (`@mcp.resource(...)`, browsable rather than queried):

- `detection://rules`, `detection://rules/{rule_name}` — this project's own curated Sigma rules (`rules/`)
- `detection://rules/by-technique/{technique_id}` — `rules/` rules tagged with a given technique
- `detection://attack/techniques/{technique_id}` — official ATT&CK technique detail merged with `rules/` coverage (gap/partial/covered)
- `mappings://list`, `mappings://{technique_id}` — ATT&CK technique-to-rule mappings (`mappings/`)
- `detection://environment/hosts`, `.../services`, `.../baselines` — environment-specific context (`environment/`)
- `detection://investigations`, `detection://investigations/{case_id}`, `detection://investigations/by-technique/{tid}` — past investigation case history (`investigations/`)

**Directory structure supporting the knowledge-base side** (as opposed to the Hayabusa-wrapper side):

- `rules/` — this project's own curated Sigma rules (YAML), distinct from the ~5000 rules bundled inside `hayabusa/rules/` that `get_hayabusa_rules`/`scan_evtx` read instead. Currently a handful of illustrative rules (credential access, lateral movement, persistence, execution) — not a comprehensive ruleset.
- `mappings/` — ATT&CK technique-to-rule mappings, one YAML file per technique ID (e.g. `T1003.001.yml`), each pointing at file(s) under `rules/`.
- `environment/` — environment-specific knowledge: `hosts.yml`, `services.yml`, `baselines.yml`. Currently placeholder/example data (fictional hostnames like `DC01`/`WEB01`) illustrating the schema — replace with real inventory.
- `investigations/` — past investigation case files, one YAML per case (e.g. `CASE-2026-0001.yml`). Currently three illustrative example cases tied to the example `rules/` — replace with real case data as investigations happen.
- `attack-data/` — on-disk cache of the official MITRE ATT&CK Enterprise STIX bundle (see Architecture below); not checked in intentionally as source, but present once fetched.

Don't assume any of `rules/`/`mappings/`/`environment/`/`investigations/` contain real, comprehensive, or production data — check current contents before relying on them for anything beyond illustrating the schema.

## Commands

Install dependencies:

```
py -3.13 -m pip install -r requirements.txt
```

(This machine's default `python`/`py` resolves to Python 3.8, which is too old — the `mcp` package requires Python 3.10+. Python 3.13 is installed separately; use `py -3.13` explicitly, both for installing and running.)

Run the server (stdio transport, for use from an MCP client like Claude Code):

```
py -3.13 server.py
```

Manual smoke test (bypasses the MCP protocol, calls `scan_evtx` directly against the bundled sample EVTX in `samples/`):

```
py -3.13 test_scan.py [path-to-evtx] [min_severity]
```

Download the Hayabusa binary itself (not a pip package) for the current platform into `./hayabusa/`:

```
py -3.13 download_hayabusa.py
```

`download_hayabusa.py` detects OS/arch (win/lin/mac × x64/x86/aarch64), pulls the matching asset from the latest GitHub release, and extracts it. On Linux it defaults to the `gnu` libc build; set `HAYABUSA_LIBC=musl` to override. After running it, either add the printed binary path's directory to `PATH` or set `HAYABUSA_PATH` to the binary itself before starting `server.py`.

There is no build step, linter config, or automated test suite yet (`test_scan.py` is a manual smoke-test script, not pytest).

The first call to anything ATT&CK-technique-aware (`analyze_coverage`, `suggest_rule`, `get_attack_technique`) downloads the ~50MB MITRE ATT&CK Enterprise STIX bundle to `attack-data/enterprise-attack.json` if it isn't already cached there — expect a one-time delay (and a network dependency) on first use in a fresh checkout.

## Architecture

### Hayabusa wrapper (scanning)

- `scan_evtx(evtx_path, min_severity="medium", rule_filter="", output_format="summary", max_results=None) -> str` — the main scanning tool. Returns a **formatted JSON string** (`json.dumps(..., indent=2)`), not a dict — the caller/MCP client gets pre-formatted text either way. Validates `min_severity`/`output_format`/`max_results` against their allowed values, checks the input file exists, locates the `hayabusa` binary via `find_hayabusa`, then shells out to `hayabusa json-timeline` with output written to a temp file (`-o`), JSONL format (`-L`), UTC timestamps (`-U`), quiet mode (`-q`), and `-w/--no-wizard` (required — without it, a first-run or ambiguous invocation can drop into an interactive prompt and hang the subprocess). The subprocess `cwd` is set to the Hayabusa binary's own directory, since its default `-r ./rules` / `-c ./rules/config` paths are relative to Hayabusa's location, not the caller's.
- **Severity filtering happens in Python after the scan, not via Hayabusa's `-m` flag.** Every run scans at all levels; `SEVERITY_RANK` (a superset of `SEVERITY_LEVELS` that also covers Hayabusa's real output quirks — see below) ranks each detection's `Level` field and keeps only those `>= min_severity`. Deliberate choice: one scan covers every severity, and filtering logic lives in one place instead of also depending on Hayabusa's own rule-loading filter.
- **Hayabusa's own severity naming doesn't match its `--min-level` input naming — verified live, not from docs.** The CLI flag accepts `informational/low/medium/high/critical`, but detection JSON emits `Level: "info"` (abbreviated) and can also emit `"emergency"` (ranked above `critical`, not a valid `--min-level` input). `SEVERITY_RANK` maps both `"informational"` and `"info"` to the same rank and includes `"emergency"` so real output is never mis-ranked or silently dropped (`SEVERITY_RANK.get(level, -1)` for anything unrecognized falls below every threshold rather than raising).
- **`rule_filter` narrows which rules Hayabusa actually loads, not just what's returned afterward.** Hayabusa has no built-in substring-on-title flag (verified against `--help`: only exact-match `--include-tag`/`--include-category`/etc), so `scan_evtx` reuses `_load_all_rules`'s keyword-matching logic (the same helper `get_hayabusa_rules` uses) to find matching rule files, copies just those into a scratch directory under the scan's temp dir (preserving subdirectory layout, since rule filenames repeat across categories), and points Hayabusa's `-r` at that instead of its default `./rules`. An empty `rule_filter` (default) runs every rule via Hayabusa's own default rules path.
- `output_format` controls response size: `"summary"` (default) keeps only `SUMMARY_FIELDS` (`Timestamp`, `RuleTitle`, `Level`, `Computer`, `Channel`, `EventID`) per detection; `"full"` returns every field Hayabusa produces (`Details`, `ExtraFieldInfo`, `RuleID`, `RecordID`, etc). `max_results` caps how many detections are returned (after severity filtering, before format truncation); the response always reports `total_detections` vs `returned` and a `truncated` boolean so a capped/summarized response is distinguishable from a genuinely small result.
- `find_hayabusa()` / `default_hayabusa_path()` — resolution order: `HAYABUSA_PATH` env var (exact file or resolvable via PATH) → `./hayabusa/hayabusa(.exe)` next to `server.py` → glob fallback for the version-suffixed binary `download_hayabusa.py` actually extracts (e.g. `hayabusa-3.10.0-win-x64.exe` — there is no literal `hayabusa.exe` after a real download) → bare `hayabusa` on PATH.
- **`evtx_path` is resolved to an absolute path (`Path(evtx_path).resolve()`) before anything else — found live, not theoretical.** Since the Hayabusa subprocess runs with `cwd` set to Hayabusa's own directory (see above), a relative `evtx_path` would otherwise be checked against the caller's cwd (`path.is_file()`, correct) but then handed to Hayabusa as `-f <that same relative string>`, which Hayabusa then resolves against *its own* directory instead — silently scanning the wrong (nonexistent) path. Caught by the "no output file" check below rather than a false clean result, but the fix removes the bug rather than just tolerating its symptom.
- **Hayabusa exits 0 even when it fails to open the evtx file** (confirmed live: a locked/in-use Windows event log, e.g. `Application.evtx` while the Event Log service holds it) — it only records the failure in its own `<hayabusa_dir>/logs/errorlog-*.log`, never in stdout/stderr, and reports 0 events scanned either way. `scan_evtx` snapshots that log directory before/after each run and treats a new `errorlog-*.log` containing `"Failed to open evtx file"` as a hard error, so a locked file isn't misreported as "clean, no detections."
- Output is read back from the temp file line-by-line and parsed as JSONL (not stdout) — Hayabusa's `json-timeline` subcommand writes structured results to `-o`, not stdout.
- All failure modes return the same JSON-string shape (`{"error": ...}`) rather than raising — invalid `min_severity`/`output_format`/`max_results`, missing input file, no rules matching `rule_filter`, missing Hayabusa binary, non-zero exit code, timeout, locked file, and unparseable output lines are all handled explicitly so a calling MCP client always gets a structured response.
- `get_hayabusa_rules(keyword="", limit=50) -> str` — parses every `*.yml` file under `<hayabusa_dir>/rules/` (Sigma-style rule definitions — title, id, level, status, tags, logsource) via the shared `_load_all_rules` helper and returns matches as JSON, sorted highest-severity-first. `keyword` is a case-insensitive substring match against title/id/category/tags combined (source is also included in the match string); empty string matches everything. `limit` is clamped to `[1, 500]` since there are ~5000 rule files — an unbounded query would otherwise dump an unreasonable amount into the response.
- **`_load_all_rules` parsing performance was a real, measured problem, not a hypothetical one**: parsing all ~5000 rule files with plain `yaml.safe_load` took ~15s per call. Fixed two ways — (1) use `yaml.CSafeLoader` (libyaml's C extension) instead of the pure-Python loader, cutting cold-parse time to ~3.4s, falling back to `yaml.SafeLoader` if libyaml isn't available; (2) `_RULES_CACHE`, a module-level cache keyed by rules directory, so parsing only happens once per server process — every call after the first is ~0.01s regardless of `keyword`/`limit`. Both the bundled Hayabusa rules dir and this project's own `rules/` (`PROJECT_RULES_DIR`) go through this same helper/cache, just keyed separately by directory. Rule files aren't expected to change during a server's lifetime — except `rules/`, which `suggest_rule` can write into (see below), so that one specific cache entry gets explicitly invalidated on write rather than assuming immutability.

### Detection knowledge base (rules / mappings / coverage)

- `PROJECT_RULES_DIR` (`rules/`) and `PROJECT_MAPPINGS_DIR` (`mappings/`) are this project's own curated content, separate from Hayabusa's bundled `hayabusa/rules/`. `detection://rules` and `detection://rules/{rule_name}` browse/read `rules/` directly; `detection://rules/by-technique/{technique_id}` filters `rules/` by an `attack.<technique_id>` Sigma tag.
- `_load_all_mappings()` parses every `mappings/*.yml` into a list of `{technique_id, name, tactic, description, rules, path}` dicts, cached in `_MAPPINGS_CACHE`. Each entry in `rules` gets an `exists` flag added (whether `rules/<path>` actually resolves to a real file) so a broken technique→rule link is visible rather than silently pointing nowhere. Backs `mappings://list`, `mappings://{technique_id}`, and `get_detection_coverage`.
- `_load_attack_techniques()` loads the official MITRE ATT&CK Enterprise technique catalog (name/description/tactics per technique ID) from the STIX bundle at `ATTACK_STIX_CACHE_PATH` (`attack-data/enterprise-attack.json`), downloading it from `ATTACK_STIX_URL` on first use if not already cached on disk, then caching the parsed form in-memory (`_ATTACK_TECHNIQUES_CACHE`) for the rest of the process. Revoked/deprecated STIX entries are skipped. **This bundle has no structured data-source fields in the version cached here** — ATT&CK moved that to separate `x-mitre-data-component` objects/relationships in newer STIX versions, which this code doesn't parse — so anything wanting a technique's "typical observable signal" (see `suggest_rule` below) has to infer it another way.
- `_coverage_for_technique(tid, all_rules)` is the **one shared definition** of coverage, used by the `detection://attack/techniques/{technique_id}` resource, `analyze_coverage`, and `suggest_rule`: `"gap"` if no `rules/` rule tags the technique, `"partial"` if only medium/low/informational rule(s) do, `"covered"` if at least one high/critical rule does.
- `get_detection_coverage(technique_id="")` — reports only on techniques **already tracked in `mappings/`**. Empty `technique_id` returns an overview of every tracked technique; a specific ID returns that mapping's detail, or `{"tracked": false}` if it isn't tracked at all. A technique absent here just means "not yet tracked," not "undetectable."
- `analyze_coverage(target)` — broader than `get_detection_coverage`: sweeps the **full official ATT&CK matrix**, not just `mappings/`-tracked techniques, so real gaps are visible even for techniques nobody has written a mapping for. `target` is either a technique ID (a parent like `"T1003"` includes all its sub-techniques) or a tactic name (case/spacing-insensitive, e.g. `"Credential Access"` → `"credential-access"`); which mode it's in is decided by `_TECHNIQUE_ID_RE` (`^T\d{4}(\.\d{3})?$`). Reports per-technique coverage plus aggregate `covered`/`partial`/`gap` counts and (for tactic queries) a `coverage_pct`.
- `suggest_rule(technique_id, create_template=False)` — for a technique that's `"gap"` or `"partial"` (stops early with a note if already `"covered"`), heuristically suggests a plausible Windows log source/event signals via `_suggest_detection_approach()`, which keyword-matches the technique's own name+description against `_DETECTION_HINTS` (a hand-built table of keyword→logsource/event-ID hints — e.g. "registry" → Sysmon EventID 12/13/14; falls back to process-creation as the most broadly available signal if nothing matches). **This is a deliberately simple heuristic, not a claim of precision** — it exists because the cached STIX bundle has no structured data-source field to look up instead (see above). With `create_template=True`, renders a starter Sigma YAML (`_build_rule_template`) into `rules/<tactic>_<slugified-technique-name>.yml` — tags/references/logsource filled in, detection logic explicitly left as a `TODO` for a human — and won't overwrite an existing file at that path. After a successful write, it pops `PROJECT_RULES_DIR`'s entry out of `_RULES_CACHE` so the new file is visible to any later call in the same server process without a restart.

### Environment context and investigation history

- `environment/hosts.yml`, `environment/services.yml`, `environment/baselines.yml` back `detection://environment/hosts`, `.../services`, `.../baselines` via `_load_environment_file()`. **Deliberately not cached** (unlike rules/mappings) — these are small files that operational users may plausibly hand-edit between calls in the same session, so every resource call re-reads from disk.
- `investigations/*.yml` (one file per case) back `detection://investigations` (index), `detection://investigations/{case_id}` (full detail incl. timeline/outcome/lessons_learned), and `detection://investigations/by-technique/{tid}` (filtered by an entry in the case's own `techniques` list). Parsed by `_load_all_investigations()`, cached in `_INVESTIGATIONS_CACHE` (same rationale as rules/mappings: historical records, not expected to change mid-session). `case_id` is matched from the YAML's own field, case-insensitively — not necessarily the filename, though by convention they match. `_investigation_summary()` trims a full case down to listing-friendly fields (drops the verbose timeline) for the index and by-technique views.

## Known gaps

- `server.py`'s `hayabusa json-timeline` flags were verified against `hayabusa v3.10.0 --help` directly (not just docs) — see `download_hayabusa.py` to fetch that version. If Hayabusa's CLI changes in a future release, re-diff against `hayabusa json-timeline --help`.
- Only scans a single EVTX file per call (`-f`), not a directory (`-d`) — extend `scan_evtx` if directory/batch scanning is needed.
- No automated tests yet — `test_scan.py` is a manual smoke-test script (imports `server.py` and calls `scan_evtx` directly), not a pytest suite.
- `rules/`, `mappings/`, `environment/`, and `investigations/` all now exist and are wired up, but currently hold only a handful of hand-written illustrative entries (a handful of curated rules/mappings, placeholder environment data, three example investigation cases) — not a comprehensive ruleset, a real inventory, or real incident history. Don't assume coverage numbers or listed hosts/cases are representative of anything beyond the illustration.
- Coverage tooling (`get_detection_coverage`, `analyze_coverage`, `suggest_rule`, `get_attack_technique`) all reason only over this project's own `rules/`, **not** the ~5000 bundled Hayabusa/Sigma rules — a technique reported as a "gap" there may still have real coverage in the bundled set (cross-check with `get_hayabusa_rules` before concluding a technique is genuinely undetectable).
- `suggest_rule`'s detection-approach suggestions come from a small hand-built keyword table (`_DETECTION_HINTS`), not from ATT&CK's own structured data-source mappings (unavailable in the cached STIX bundle version — see Architecture) — treat suggestions as a first-pass starting point, not authoritative guidance.
- The ATT&CK STIX bundle (`attack-data/enterprise-attack.json`, ~50MB) is fetched from GitHub on first use of any ATT&CK-aware tool/resource if not already cached on disk — a fresh checkout needs network access at least once.
