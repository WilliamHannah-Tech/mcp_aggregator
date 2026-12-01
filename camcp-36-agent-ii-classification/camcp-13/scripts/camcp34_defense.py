"""CAMCP-34 evidence ledger template and cautious local quality review.

Never queries AWS or Entra, never verifies live proof, never certifies security.
"""
from __future__ import annotations
import argparse
import datetime as dt
import json
import re
from pathlib import Path

GATES = tuple(f"L{i:02d}" for i in range(1, 19))
STATES = frozenset({"PASS", "FAIL", "BLOCKED", "NOT_RUN"})
CATEGORIES = {
    "architecture": 15, "iam": 15, "live_deployment": 15,
    "authorization_revocation": 20, "operations_cost": 10,
    "evidence_confidentiality": 15, "oral_defense": 10,
}
# This is an aid against accidental leakage, not a secret scanner.
DANGER = re.compile(
    r"(?i)(?:bearer\s+[a-z0-9_.-]{12,}|eyJ[a-zA-Z0-9_-]{30,}"
    r"|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    r"|(?:client_secret|refresh_token|access_token|authorization)\s*[:=]\s*[^\s]{6,})"
)
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,180}\Z")


def template() -> dict:
    return {
        "stage": "CAMCP-34", "mode": "OPERATOR_TEMPLATE",
        "live_evidence_verified": False, "security_signoff": False,
        "reviewer_id": "", "change_ticket": "",
        "operator_notes": "Not run. Attach sanitized evidence after supervised live testing.",
        "gates": {g: {"status": "NOT_RUN", "evidence_ref": "", "notes": ""} for g in GATES},
        "rubric": {category: 0 for category in CATEGORIES},
    }


def review(record: dict) -> dict:
    if not isinstance(record, dict) or record.get("stage") != "CAMCP-34":
        raise ValueError("Expected CAMCP-34 record")
    data = json.dumps(record, ensure_ascii=True, sort_keys=True)
    if DANGER.search(data):
        raise ValueError("Potential secret/token in evidence; redact before review")
    gates = record.get("gates")
    if not isinstance(gates, dict) or set(gates) != set(GATES):
        raise ValueError("Evidence ledger must contain exactly L01–L18")
    counts = {s: 0 for s in sorted(STATES)}
    flagged = []
    for k in GATES:
        entry = gates[k]
        if not isinstance(entry, dict) or entry.get("status") not in STATES:
            raise ValueError(f"Invalid status for {k}")
        state = entry["status"]
        counts[state] += 1
        evidence = entry.get("evidence_ref", "")
        notes = entry.get("notes", "")
        if not isinstance(evidence, str) or not isinstance(notes, str):
            raise ValueError(f"Expected text fields in {k}")
        if state == "PASS" and (not REF.fullmatch(evidence) or not notes.strip()):
            flagged.append(f"{k}: a PASS requires sanitized evidence reference and reviewer notes")
        if state in {"BLOCKED", "FAIL"} and not notes.strip():
            flagged.append(f"{k}: explain the blocker/failure")
    rubric = record.get("rubric")
    if not isinstance(rubric, dict) or set(rubric) != set(CATEGORIES):
        raise ValueError("Rubric missing or unexpected categories")
    for category, max_points in CATEGORIES.items():
        score = rubric[category]
        if type(score) is not int or not 0 <= score <= max_points:
            raise ValueError(f"Invalid rubric score {category} (0..{max_points})")
    if counts["PASS"] < len(GATES):
        flagged.append("Live security acceptance incomplete: at least one gate is not PASS")
    if not record.get("security_signoff") or not str(record.get("reviewer_id", "")).strip():
        flagged.append("Independent security reviewer signoff absent")
    if not record.get("live_evidence_verified"):
        flagged.append("Live evidence has not been independently verified")
    # L16 requires independent async worker authorization; cannot be waived via the ledger.
    if gates["L16"]["status"] != "PASS":
        flagged.append("L16 async reauthorization not evidenced; privileged async rollout blocked")
    return {
        "stage": "CAMCP-34", "mode": "LOCAL_LEDGER_REVIEW",
        "checked_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "gate_counts": counts, "rubric_score": sum(rubric.values()),
        "rubric_max": sum(CATEGORIES.values()),
        "issues": flagged, "ledger_complete": not flagged,
        "live_testing_performed_by_this_script": False,
        "deployment_certified_by_this_script": False,
        "warning": "Record is operator-supplied and not authenticated; external reviewer must independently validate AWS/Entra evidence",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("template", "review"), default="template")
    parser.add_argument("--manifest", type=Path, help="Existing operator-edited CAMCP-34 JSON for review mode")
    parser.add_argument("--out", type=Path, default=Path("evidence/camcp34-review.json"))
    args = parser.parse_args(argv)
    try:
        if args.mode == "template":
            if args.manifest:
                raise ValueError("Template does not read an operator manifest")
            result = template()
        else:
            if not args.manifest or not args.manifest.is_file():
                raise ValueError("Review requires an existing --manifest file")
            result = review(json.loads(args.manifest.read_text(encoding="utf-8")))
        args.out.parent.mkdir(parents=True, exist_ok=True)
        if args.mode == "review" and args.out.resolve() == args.manifest.resolve():
            raise ValueError("Do not overwrite input operator evidence manifest")
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"CAMCP-34 {args.mode}: {args.out}")
        return 0 if args.mode == "template" or result["ledger_complete"] else 2
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
