"""Emergency deny activation. Deliberately CLI and exact confirmation guarded.
Operator must have separate write privileges; runtime Lambda is read-only.
"""
import argparse
from src.identity.verified_principal import guid


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--tenant',required=True)
    parser.add_argument('--user',required=True)
    parser.add_argument('--region',default='us-east-1')
    parser.add_argument('--profile',required=True)
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--confirm',default='')
    a=parser.parse_args()
    tenant,user=guid(a.tenant),guid(a.user)
    if not a.apply:
        print('PLAN ONLY: emergency deny would be written for the specified tenant and user. No AWS access.')
        return
    if a.confirm != 'DENY-CAMCP-USER':
        parser.error('Apply requires --confirm DENY-CAMCP-USER')
    import boto3
    session=boto3.Session(profile_name=a.profile,region_name=a.region)
    table=session.resource('dynamodb').Table('camcp-dev-revocations')
    table.update_item(Key={'pk':'TENANT#'+tenant,'sk':'USER#'+user},
                      UpdateExpression='SET revoked = :yes',
                      ExpressionAttributeValues={':yes':True})
    check=table.get_item(Key={'pk':'TENANT#'+tenant,'sk':'USER#'+user},ConsistentRead=True)
    if check.get('Item',{}).get('revoked') is not True:
        raise RuntimeError('Emergency deny verification failed')
    print('Emergency deny recorded and strongly-consistent readback verified. Prove interceptor enforcement separately.')

if __name__=='__main__':
    main()
