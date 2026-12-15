"""Synthetic checks; no network access or external credentials."""
import unittest
from unittest.mock import Mock, patch
from arc_cli.portfolio_client import Client, endpoint
from arc_cli.portfolio_mcp import require_fixture_client


class ClientBoundaryTests(unittest.TestCase):
    def test_origins_reject_ambiguous_or_invalid_authorities(self):
        for origin in (' https://example.org', 'https://example.org\n',
                       'https://example.org?', 'https://example.org#',
                       'https://@example.org', 'https://example.org:',
                       'https://example.org:65536', 'https://example.org:0',
                       'https://example.org%2f', 'https://example.org\\bad',
                       'http://example.org'):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                endpoint(origin)

    def test_valid_origins_are_preserved(self):
        for origin in ('https://example.org', 'https://example.org:8443',
                       'http://127.0.0.1:8769', 'http://[::1]:8769',
                       'http://localhost:8769'):
            self.assertEqual(endpoint(origin+'/'),origin)

    @patch('arc_cli.portfolio_client.json_request')
    def test_run_identity_cannot_select_a_different_route(self, request):
        client=Client('https://example.org','synthetic')
        for run in ('', 'abc', 'a'*32+'/evidence', 'a'*32+'?x=1', 'a'*32+'%2f', None):
            for method in (client.show,client.evidence,client.cancel):
                with self.subTest(run=run,method=method), self.assertRaises(ValueError):
                    method(run)
            with self.assertRaises(ValueError):
                client.approve(run,'digest')
        request.assert_not_called()

    @patch('arc_cli.portfolio_client.json_request')
    def test_only_declared_routes_and_methods_reach_transport(self, request):
        client=Client('https://example.org','synthetic')
        run='a'*32
        for path,data in [('/v1/shutdown',None),('/v1/health',{}),
                          ('/v1/unknown',None),('/v1/runs/'+run+'/approve',None),
                          ('/v1/runs/'+run+'/evidence',{}),('/v1/runs?x=1',None)]:
            with self.subTest(path=path,data=data), self.assertRaises(ValueError):
                client.call(path,data)
        request.assert_not_called()
        client.evidence(run)
        request.assert_called_once_with('https://example.org/v1/runs/'+run+'/evidence','synthetic',None)

    def test_mcp_refuses_wrong_profile_or_privileged_credential(self):
        for health in ({'role':'client'}, {'profile':'live','role':'client'},
                       {'profile':'fixture-only','role':'operator'}, None):
            client=Mock()
            client.health.return_value=health
            with self.assertRaises(ValueError):
                require_fixture_client(client)
        client=Mock()
        client.health.return_value={'profile':'fixture-only','role':'client'}
        require_fixture_client(client)


if __name__=='__main__':
    unittest.main()
