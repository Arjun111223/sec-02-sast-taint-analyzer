"""Run the SAST engine over the test corpus and emit a SARIF report."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from analyzer import SEV_ORDER, analyze_file, to_sarif

HERE = Path(__file__).parent
CASES = HERE / "testcases"


def main() -> None:
    vuln = analyze_file(CASES / "vulnerable_app.py")
    safe = analyze_file(CASES / "safe_app.py")

    print(f"SCANNED: vulnerable_app.py, safe_app.py\n")
    print("FINDINGS IN vulnerable_app.py")
    print(f"{'sev':9s} {'line':>5} {'rule':26s} {'cwe':9s} message")
    for f in sorted(vuln, key=lambda f: (SEV_ORDER[f.severity], f.line)):
        print(f"{f.severity:9s} {f.line:5d} {f.rule:26s} {f.cwe:9s} {f.message}")
        if f.taint_path:
            print(f"{'':16s}taint: {' -> '.join(f.taint_path)}")
        print(f"{'':16s}{f.owasp}")

    print(f"\nFINDINGS IN safe_app.py (should be zero): {len(safe)}")
    for f in safe:
        print(f"  FALSE POSITIVE  line {f.line}: {f.rule} - {f.message}")

    sev = Counter(f.severity for f in vuln)
    rules = Counter(f.rule for f in vuln)
    print(f"\nSUMMARY")
    print(f"  true positives : {len(vuln)} across {len(rules)} rule classes")
    print(f"  severity       : " + ", ".join(
        f"{k} {sev[k]}" for k in ("critical", "high", "medium", "low") if sev[k]))
    print(f"  false positives: {len(safe)}")
    prec = len(vuln) / max(1, len(vuln) + len(safe))
    print(f"  precision      : {prec:.1%}")
    print(f"  rule classes   : " + ", ".join(sorted(rules)))

    sarif = to_sarif(vuln + safe)
    out = HERE / "results.sarif"
    out.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    print(f"\nSARIF 2.1.0 report written to {out.name} "
          f"({len(sarif['runs'][0]['results'])} results, "
          f"{len(sarif['runs'][0]['tool']['driver']['rules'])} rules) "
          "- ingestible by GitHub code scanning")

    crit = sum(1 for f in vuln if f.severity == "critical")
    print(f"\nCI GATE: {crit} critical findings -> "
          f"{'BUILD FAILED' if crit else 'build passes'}")


if __name__ == "__main__":
    main()
