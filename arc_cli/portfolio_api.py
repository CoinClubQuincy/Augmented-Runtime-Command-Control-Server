"""Authenticated loopback gateway for the portable ARC fixture worker only."""
from __future__ import annotations
import argparse
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from .portfolio_graph import CATALOG, Store, graph


MAX_BODY = 4096
RUN_PATH = re.compile(r'/v1/runs/([0-9a-f]{32})(?:/(evidence|approve|cancel))?\Z')


def read_token(path):
    path = Path(path); info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (os.name == 'posix' and (info.st_mode & 0o077 or info.st_uid != os.getuid())):
        raise ValueError('credential must be an owner-only regular file')
    token = path.read_text(encoding='utf-8').strip()
    if len(token) < 32 or len(token) > 256 or not re.fullmatch(r'[A-Za-z0-9_-]+', token):
        raise ValueError('invalid credential format')
    return token


def new_token(path):
    path = Path(path)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        out.write(secrets.token_urlsafe(32) + '\n')


class Gateway(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, db, client, operator, port=8769):
        if client == operator or min(len(client), len(operator)) < 32:
            raise ValueError('separate client and operator credentials are required')
        self.db = db; self.client_token = client; self.operator_token = operator
        self.stopping = threading.Event(); self.worker_ready = threading.Event(); self.worker_state = 'starting'; self.worker_error = None
        # Initialize WAL and schema before accepting concurrent requests.
        initial = Store(db); initial.close()
        super().__init__(('127.0.0.1', port), Handler)

    def worker(self):
        store = None
        try:
            store = Store(self.db, initialize=False); self.worker_state = 'running'; self.worker_ready.set()
            while not self.stopping.is_set():
                store.tick(); self.stopping.wait(0.3)
            self.worker_state = 'stopped'
        except Exception as exc:
            # Fail closed; expose only the exception class, not sensitive paths.
            self.worker_error = type(exc).__name__; self.worker_state = 'failed'
        finally:
            self.worker_ready.set()
            if store is not None: store.close()


class Handler(BaseHTTPRequestHandler):
    server_version = 'ARCFixture/1'
    def setup(self):
        self.request.settimeout(5); super().setup()
    def log_message(self, *_): pass
    def reply(self, code, payload):
        body = json.dumps(payload, separators=(',', ':')).encode()
        self.send_response(code); self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def role(self):
        # No browser cross-origin access or DNS rebinding. Native clients do not send Origin.
        allowed = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
        if self.headers.get('Host') not in allowed or self.headers.get('Origin'):
            self.reply(403, {'error':'local native clients only'}); return None
        token = self.headers.get('Authorization','')
        if hmac.compare_digest(token, 'Bearer ' + self.server.operator_token): return 'operator'
        if hmac.compare_digest(token, 'Bearer ' + self.server.client_token): return 'client'
        self.reply(401, {'error':'valid credential required'}); return None
    def body(self):
        if self.headers.get('Transfer-Encoding') or self.headers.get('Content-Type','').split(';')[0] != 'application/json':
            raise ValueError('JSON content required')
        n = int(self.headers.get('Content-Length','-1'))
        if not 0 <= n <= MAX_BODY: raise ValueError('invalid body length')
        data = json.loads(self.rfile.read(n))
        if not isinstance(data,dict): raise ValueError('object required')
        return data
    def do_GET(self): self.handle_route(False)
    def do_POST(self): self.handle_route(True)
    def handle_route(self, write):
        role = self.role()
        if not role: return
        path = self.path
        if urlsplit(path).query or urlsplit(path).fragment:
            self.reply(400, {'error':'query not supported'}); return
        store = Store(self.server.db, initialize=False)
        try:
            if not write and path == '/v1/health': out = {'profile':'fixture-only','role':role,'worker':self.server.worker_state,'worker_error':self.server.worker_error}
            elif not write and path == '/v1/catalog': out = {name:graph(name) for name in CATALOG}
            elif not write and path == '/v1/runs': out = store.list()
            elif write and path == '/v1/runs':
                data = self.body()
                if set(data) != {'name'} or data['name'] not in CATALOG: raise ValueError('known fixture name required')
                out = {'run':store.submit(data['name'])}
            elif write and path == '/v1/shutdown':
                if role != 'operator': self.reply(403,{'error':'operator required'}); return
                if self.body(): raise ValueError('empty object required')
                self.server.stopping.set(); self.reply(200,{'stopping':True})
                threading.Thread(target=self.server.shutdown,daemon=True).start(); return
            else:
                match = RUN_PATH.fullmatch(path)
                if not match: self.reply(404,{'error':'unknown route'}); return
                run, op = match.groups()
                if not write and op is None: out = store.get(run)
                elif not write and op == 'evidence': out = store.evidence(run)
                elif write and op in ('approve','cancel'):
                    if role != 'operator': self.reply(403,{'error':'operator required'}); return
                    data = self.body()
                    if op == 'approve':
                        if set(data) != {'plan_hash'} or not isinstance(data['plan_hash'],str): raise ValueError('exact plan hash required')
                        store.approve(run,data['plan_hash']); out = {'approved':run}
                    else:
                        if data: raise ValueError('empty object required')
                        store.cancel(run); out = {'cancelled':run}
                else: self.reply(405,{'error':'method not allowed'}); return
            self.reply(200,out)
        except (ValueError, KeyError, TypeError): self.reply(400,{'error':'invalid input, unknown run, or invalid state'})
        finally: store.close()


def serve(db, client, operator, port):
    with Gateway(db,client,operator,port) as server:
        worker = threading.Thread(target=server.worker,daemon=True); worker.start()
        if not server.worker_ready.wait(10) or server.worker_state != 'running':
            server.stopping.set(); worker.join(timeout=10)
            raise RuntimeError('fixture worker failed to initialize')
        try: server.serve_forever(poll_interval=0.2)
        finally: server.stopping.set(); worker.join(timeout=10)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('token').add_argument('path',type=Path)
    s=sub.add_parser('serve'); s.add_argument('--db',type=Path,required=True); s.add_argument('--client-token-file',type=Path,required=True); s.add_argument('--operator-token-file',type=Path,required=True); s.add_argument('--port',type=int,default=8769)
    a=p.parse_args(argv)
    try:
        if a.cmd=='token': new_token(a.path)
        else: serve(a.db,read_token(a.client_token_file),read_token(a.operator_token_file),a.port)
    except KeyboardInterrupt: return 0
    return 0


if __name__=='__main__': raise SystemExit(main())
