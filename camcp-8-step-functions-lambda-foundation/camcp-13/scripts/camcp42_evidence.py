"""Offline CAMCP-42 review. Does not call AWS or verify cryptographic signatures."""
import argparse
import json
from pathlib import Path
from src.agent_ii.audit_egress import LiveLedger, assess_ledger

def main():
    parser=argparse.ArgumentParser(description="CAMCP-42 structural evidence ledger")
    parser.add_argument("--mode",choices=("template", "review"),required=True)
    parser.add_argument("--manifest")
    parser.add_argument("--out",required=True)
    args=parser.parse_args()
    if args.mode=="template":
        output=LiveLedger().model_dump(mode="json")
    else:
        if not args.manifest:
            parser.error("--manifest required in review mode")
        output=assess_ledger(LiveLedger.model_validate_json(Path(args.manifest).read_text()))
    if args.mode == "review":
        output["execution_mode"]="OFFLINE_STRUCTURE_ONLY"
        output["aws_tested"]=False
        output["network_egress_tested"]=False
    dest=Path(args.out)
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(output,indent=2,sort_keys=True)+"\n")
    print(json.dumps(output,indent=2))
    if args.mode=="review" and not output["structural_evidence_complete"]:
        raise SystemExit(2)

if __name__ == "__main__":
    main()
