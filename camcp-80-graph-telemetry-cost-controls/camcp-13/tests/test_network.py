import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
NETWORK = (ROOT / "infrastructure/stacks/network.py").read_text()
APP = (ROOT / "infrastructure/app.py").read_text()


class NetworkStaticTests(unittest.TestCase):
    def test_explicit_opt_in_only(self):
        self.assertIn('if target == "network"', APP)
        self.assertNotIn('target in {"network", "all"}', APP)

    def test_no_default_nat_or_igw(self):
        self.assertIn("nat_gateways=0", NETWORK)
        self.assertIn("create_internet_gateway=False", NETWORK)
        self.assertIn("PRIVATE_ISOLATED", NETWORK)

    def test_vpc_endpoints_and_dns(self):
        self.assertIn("GatewayVpcEndpointAwsService.S3", NETWORK)
        self.assertIn("GatewayVpcEndpointAwsService.DYNAMODB", NETWORK)
        self.assertIn("enable_dns_support=True", NETWORK)

    def test_sg_no_all_open(self):
        self.assertEqual(NETWORK.count("allow_all_outbound=False"), 2)
        self.assertNotIn('Port.all_traffic()', NETWORK)
        self.assertNotIn('Peer.any_ipv4()', NETWORK)
        self.assertIn("target_sg.add_ingress_rule", NETWORK)

    def test_no_mcp_target_or_lambda_deployed(self):
        self.assertNotIn("CfnGatewayTarget", NETWORK)
        self.assertNotIn("lambda_.Function", NETWORK)

if __name__ == "__main__":
    unittest.main()
