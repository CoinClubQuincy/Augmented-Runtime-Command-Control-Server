import unittest
from netrunner.routing import Capability, Connectivity, Mode, Route, select_route


class NetRunnerRoutingTests(unittest.TestCase):
    def test_offline_local_preferred(self):
        self.assertEqual(select_route(Capability(True, True), Mode.OFFLINE, Connectivity(True, True)), Route.LOCAL)

    def test_offline_never_delegates(self):
        self.assertEqual(select_route(Capability(arc=True), Mode.OFFLINE, Connectivity(True, True)), Route.UNAVAILABLE)

    def test_lan_preferred_when_verified(self):
        self.assertEqual(select_route(Capability(arc=True), Mode.REMOTE, Connectivity(True, True)), Route.ARC_LAN)

    def test_lan_mode_does_not_use_tailnet(self):
        self.assertEqual(select_route(Capability(arc=True), Mode.LAN, Connectivity(tailnet_verified=True)), Route.UNAVAILABLE)

    def test_remote_tailnet(self):
        self.assertEqual(select_route(Capability(arc=True), Mode.REMOTE, Connectivity(tailnet_verified=True)), Route.ARC_TAILNET)

    def test_no_verified_route(self):
        self.assertEqual(select_route(Capability(arc=True), Mode.REMOTE, Connectivity()), Route.UNAVAILABLE)

    def test_consequential_action_requires_review(self):
        self.assertEqual(select_route(Capability(arc=True, consequential=True), Mode.LAN, Connectivity(lan_verified=True)), Route.APPROVAL_REQUIRED)

    def test_unknown_mode_fails_closed(self):
        self.assertEqual(select_route(Capability(local=True), "unknown", Connectivity()), Route.UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
