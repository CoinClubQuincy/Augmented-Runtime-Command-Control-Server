import tempfile
import threading
import time
import unittest
from pathlib import Path
from arc_cli.portfolio_api import Gateway, new_token, read_token
from arc_cli.portfolio_client import Client, endpoint


class APITests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)
        new_token(self.path/'client'); new_token(self.path/'operator')
        self.server=Gateway(self.path/'demo.sqlite3',read_token(self.path/'client'),read_token(self.path/'operator'),0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        self.worker=threading.Thread(target=self.server.worker,daemon=True); self.worker.start()
        self.addCleanup(self.stop)
        self.url=f'http://127.0.0.1:{self.server.server_port}'
        self.client=Client(self.url,read_token(self.path/'client')); self.operator=Client(self.url,read_token(self.path/'operator'))
    def stop(self):
        self.server.stopping.set(); self.server.shutdown(); self.thread.join(2); self.worker.join(2); self.server.server_close()
    def wait(self,run,state):
        for _ in range(80):
            out=self.client.show(run)
            if out['status']==state:return out
            time.sleep(.05)
        self.fail(f'not {state}')
    def test_roles_and_background_worker(self):
        self.assertEqual('client',self.client.health()['role'])
        self.assertEqual(7,len(self.client.catalog()))
        run=self.client.submit('continuity')['run']; waiting=self.wait(run,'awaiting_approval')
        with self.assertRaises(ValueError): self.client.approve(run,waiting['plan_hash'])
        with self.assertRaises(ValueError): self.operator.approve(run,'wrong')
        self.operator.approve(run,waiting['plan_hash'])
        # No client requests while the independent worker advances.
        time.sleep(1.2)
        self.assertEqual('verified',Client(self.url,read_token(self.path/'client')).show(run)['status'])
        self.assertEqual(1,sum(e['node']=='execute' for e in self.client.evidence(run)))
    def test_unauthorized_and_validation(self):
        with self.assertRaises(ValueError): Client(self.url,'bad').health()
        with self.assertRaises(ValueError): self.client.submit('unknown')
        with self.assertRaises(ValueError): self.client.call('/v1/shutdown',{})
        with self.assertRaises(ValueError): endpoint('http://remote.example')
        with self.assertRaises(ValueError): endpoint('https://secret@remote.example')
        self.assertEqual('https://remote.example',endpoint('https://remote.example/'))


if __name__=='__main__': unittest.main()
