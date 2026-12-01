"""CAMCP-58 GitHub MCP operator manifest and offline structural review; no cloud changes."""
import argparse
import json
from src.mcp_trust.github_operator import template, load_manifest, load_live, review
from src.mcp_trust.github_live_acceptance import safe_write

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode',choices=['template','review'],default='template')
    parser.add_argument('--out',default='evidence/camcp58-operator-manifest.json')
    parser.add_argument('--manifest')
    parser.add_argument('--live-ledger')
    args=parser.parse_args()
    if args.mode=='template':
        val=template()
        safe_write(args.out,val.model_dump(mode='json'))
        print(json.dumps({'mode':'TEMPLATE_ONLY','controls':len(val.controls),'state':'NOT_RUN','out':args.out}))
        return
    if not args.manifest or not args.live_ledger:
        parser.error('--mode review requires --manifest and --live-ledger')
    report=review(load_manifest(args.manifest),load_live(args.live_ledger))
    safe_write(args.out,report)
    print(json.dumps(report,sort_keys=True))
    if not report['handoff_structurally_complete']:
        raise SystemExit(2)

if __name__=='__main__':main()
