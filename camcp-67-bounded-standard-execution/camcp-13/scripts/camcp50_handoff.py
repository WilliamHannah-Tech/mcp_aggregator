"""CAMCP-50 safe offline operator template and structural review; never changes AWS."""
import argparse
import json
from src.mcp_trust.operator_readiness import template, load_manifest, review
from src.mcp_trust.resilience import safe_read,safe_write

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode",choices=["template","review"],default="template")
    p.add_argument("--out",default="evidence/camcp50-operator-manifest.json")
    p.add_argument("--manifest")
    p.add_argument("--live-ledger")
    a=p.parse_args()
    if a.mode=="template":
        safe_write(a.out,template().model_dump(mode="json"))
        print(json.dumps({"mode":"TEMPLATE_ONLY","controls":len(template().controls),"state":"NOT_RUN","out":a.out}))
        return
    if not a.manifest or not a.live_ledger:
        p.error("review requires --manifest and --live-ledger")
    report=review(load_manifest(a.manifest),safe_read(a.live_ledger))
    safe_write(a.out,report)
    print(json.dumps(report,sort_keys=True))
    if not report["handoff_structurally_complete"]:
        raise SystemExit(2)
if __name__=="__main__": main()
