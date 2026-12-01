"""Generate nonsecret AgentCore config. Never store bearer tokens."""
import argparse,json
from pathlib import Path
from src.identity.authorizer_config import gateway_authorizer

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--tenant',required=True)
    ap.add_argument('--api-client',required=True)
    ap.add_argument('--client',action='append',required=True)
    ap.add_argument('--out',required=True)
    args=ap.parse_args()
    cfg=gateway_authorizer(tenant_id=args.tenant,api_client_id=args.api_client,allowed_clients=args.client)
    path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(cfg,indent=2)+'\n')
    print(f'Wrote nonsecret gateway authorization template: {path}')
    print('Important: add a trusted azp allowlist policy at gateway/tool boundary.')
if __name__=='__main__':main()
