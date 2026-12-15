"""Optional SDK-based stdio MCP adapter. Only fixture discovery, submission and inspection."""
from __future__ import annotations
import argparse
from .portfolio_api import read_token
from .portfolio_client import Client


def build_server(client):
    try:
        from mcp.server.fastmcp import FastMCP  # official SDK v1, optional
    except ImportError as exc:
        raise RuntimeError('install the reviewed MCP v1 SDK before running this adapter') from exc
    server=FastMCP('ARC fixture demonstrations')
    @server.tool()
    def arc_demo_catalog() -> dict:
        """Discover deterministic ARC fixture graph loops, not live host commands."""
        return client.catalog()
    @server.tool()
    def arc_demo_submit(name: str) -> dict:
        """Submit a known fixture objective. Execution waits for a human operator."""
        return client.submit(name)
    @server.tool()
    def arc_demo_runs() -> list:
        """List persistent fixture objectives."""
        return client.runs()
    @server.tool()
    def arc_demo_show(run: str) -> dict:
        """Inspect the objective, graph and current state."""
        return client.show(run)
    @server.tool()
    def arc_demo_evidence(run: str) -> list:
        """Inspect verified hash-linked fixture evidence."""
        return client.evidence(run)
    return server


def require_fixture_client(client):
    health=client.health()
    if not isinstance(health,dict) or health.get('profile')!='fixture-only' or health.get('role')!='client':
        raise ValueError('MCP requires a fixture-only gateway and non-operator client credential')


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--url',default='http://127.0.0.1:8769'); p.add_argument('--client-token-file',required=True); a=p.parse_args(argv)
    client=Client(a.url,read_token(a.client_token_file))
    try: require_fixture_client(client)
    except ValueError as exc: p.error(str(exc))
    build_server(client).run(transport='stdio')


if __name__=='__main__': main()
