import tempfile
import unittest
from pathlib import Path
from arc_cli.portfolio_demo import Demo, run

class PortfolioDemoTests(unittest.TestCase):
    def test_all_checks(self):
        result=run()
        self.assertTrue(result['passed'])
        self.assertEqual(9,len(result['checks']))
        self.assertIn('synthetic',result['scope'])

    def test_different_scope_and_actor(self):
        with tempfile.TemporaryDirectory() as d:
            demo=Demo(d)
            request={'actor':'demo-worker','target':'A','operation':'classify','idempotency':'one'}
            token=demo.approve(request,'demo-reviewer')['approval']
            for change in ({'target':'outside'}, {'actor':'other'}, {'operation':'shell'}, {'idempotency':'changed'}):
                self.assertEqual('blocked',demo.execute({**request,**change},token)['state'])
            self.assertEqual({'A':'pending','B':'pending'},demo.records)
            self.assertEqual('verified',demo.execute(request,token)['state'])

    def test_failed_verification_cannot_be_retried_as_new_execution(self):
        with tempfile.TemporaryDirectory() as d:
            demo=Demo(d)
            request={'actor':'demo-worker','target':'A','operation':'classify','idempotency':'one'}
            token=demo.approve(request,'demo-reviewer')['approval']
            self.assertEqual('claimed_not_verified',demo.execute(request,token,simulate_fault=True)['state'])
            self.assertEqual('replayed',demo.execute(request,token)['state'])
            self.assertEqual('incorrect',demo.records['A'])

if __name__=='__main__': unittest.main()
