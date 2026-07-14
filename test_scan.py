#!/usr/bin/env python3
"""Manual smoke test: import server.py directly and call scan_evtx against a sample EVTX.

Not a pytest suite — just a quick way to exercise the tool end-to-end without
going through the MCP protocol. Run with:

    py -3.13 test_scan.py [path-to-evtx] [min_severity]

Defaults to samples/CA_Mimikatz_Memssp_Sysmon11.evtx (from
https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) and min_severity=informational.
"""
import json
import sys
from pathlib import Path

# Importing server.py directly (rather than going through the MCP protocol) lets
# us call scan_evtx() like a normal Python function for quick manual testing.
import server

# A real attack-technique sample checked into samples/ so this script works
# out of the box with no arguments.
DEFAULT_SAMPLE = Path(__file__).resolve().parent / "samples" / "CA_Mimikatz_Memssp_Sysmon11.evtx"


def main():
    # Both arguments are optional — fall back to the bundled sample file and
    # the most permissive severity so a plain `py -3.13 test_scan.py` always works.
    evtx_path = sys.argv[1] if len(sys.argv) > 1 else str(DEFAULT_SAMPLE)
    min_severity = sys.argv[2] if len(sys.argv) > 2 else "informational"

    print(f"Scanning {evtx_path} (min_severity={min_severity})...")
    # scan_evtx returns a JSON *string* (see server.py), so parse it back into
    # a dict here to print a readable summary instead of a raw JSON blob.
    raw = server.scan_evtx(evtx_path, min_severity=min_severity)
    result = json.loads(raw)

    if "error" in result:
        print(f"ERROR: {result['error']}")
        sys.exit(1)

    # Print a one-line summary per detection (capped at 5) rather than dumping
    # the full JSON, so the output is quick to scan for a smoke test.
    print(f"total_detections: {result['total_detections']}")
    for d in result["detections"][:5]:
        print(f"  [{d.get('Level')}] {d.get('RuleTitle')} (EventID {d.get('EventID')})")
    if result["total_detections"] > 5:
        print(f"  ... and {result['total_detections'] - 5} more")


if __name__ == "__main__":
    main()
