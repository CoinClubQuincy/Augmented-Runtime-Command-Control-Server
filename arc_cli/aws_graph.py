#!/usr/bin/env python3
"""Read-only AWS resource graph for the ARC command spine.

Every operation is a fixed AWS CLI read.  The adapter intentionally returns
partial results with explicit per-service errors: unavailable IAM permissions
are topology information, not a reason to fabricate an empty control plane.
"""
from __future__ import annotations

import concurrent.futures
import datetime as dt
import fcntl
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
try:
    from arc_cli.procenv import AWS_ENV, child_env
except ImportError:  # run directly as a script
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from arc_cli.procenv import AWS_ENV, child_env


# Keep this catalogue declarative and read-only.  Add a service here before it
# becomes reachable through the spine; arbitrary `aws ...` passthrough is not
# an accepted control-plane interface.
OPERATIONS: dict[str, list[str]] = {
    "identity": ["sts", "get-caller-identity"],
    "inventory": ["resourcegroupstaggingapi", "get-resources", "--resources-per-page", "100"],
    "cloudformation": ["cloudformation", "list-stacks"],
    "apigateway": ["apigateway", "get-rest-apis", "--limit", "500"],
    "apigatewayv2": ["apigatewayv2", "get-apis", "--max-results", "500"],
    "lambda": ["lambda", "list-functions"],
    "logs": ["logs", "describe-log-groups", "--limit", "100"],
    "cloudwatch": ["cloudwatch", "describe-alarms", "--max-records", "100"],
    "sqs": ["sqs", "list-queues"],
    "eventbridge": ["events", "list-event-buses"],
    "ecs": ["ecs", "list-clusters"],
    "codebuild": ["codebuild", "list-projects"],
    "codepipeline": ["codepipeline", "list-pipelines"],
    "dynamodb": ["dynamodb", "list-tables"],
    "s3": ["s3api", "list-buckets"],
    "ecr": ["ecr", "describe-repositories", "--max-results", "100"],
    "stepfunctions": ["stepfunctions", "list-state-machines", "--max-results", "100"],
    "opensearch": ["opensearch", "list-domain-names"],
    "cloudfront": ["cloudfront", "list-distributions"],
    "waf": ["wafv2", "list-web-acls", "--scope", "REGIONAL", "--limit", "100"],
    "route53": ["route53", "list-hosted-zones", "--max-items", "100"],
    "cognito": ["cognito-idp", "list-user-pools", "--max-results", "60"],
    "iam": ["iam", "list-roles", "--max-items", "100"],
    "secrets": ["secretsmanager", "list-secrets", "--max-results", "100"],
    "network.vpcs": ["ec2", "describe-vpcs"],
    "network.subnets": ["ec2", "describe-subnets"],
    "network.security-groups": ["ec2", "describe-security-groups"],
    "health": ["health", "describe-events", "--max-results", "100"],
}


def _run(name: str) -> dict[str, Any]:
    command = ["aws", *OPERATIONS[name], "--output", "json", "--no-cli-pager"]
    try:
        # A credential_process may spawn TPM helpers. Start an isolated process
        # group so a timeout removes the entire tree, not only the AWS parent.
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, start_new_session=True, env=child_env(AWS_ENV))
        stdout, stderr = process.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            stdout, stderr = process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate()
        return {"kind": name, "ok": False, "error": "credential or AWS API call timed out after 20 seconds"}
    except OSError as exc:
        return {"kind": name, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if process.returncode:
        return {"kind": name, "ok": False, "error": stderr.strip()[:800] or f"aws exit {process.returncode}"}
    try:
        payload: Any = json.loads(stdout or "{}")
    except ValueError:
        payload = {"text": stdout.strip()}
    return {"kind": name, "ok": True, "data": payload}


def collect(names: list[str]) -> dict[str, Any]:
    selected = list(OPERATIONS) if names == ["graph"] else names
    unknown = [name for name in selected if name not in OPERATIONS]
    if unknown:
        raise ValueError(f"unknown AWS surface: {', '.join(unknown)}")
    # The TPM-backed credential broker is deliberately serialized.  Parallel
    # AWS subprocesses would contend for the broker and turn an honest read
    # into a thundering herd; override only after replacing that broker.
    workers = max(1, min(int(os.environ.get("ARC_AWS_MAX_WORKERS", "1")), len(selected)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_run, selected))
    identity = next((item.get("data", {}) for item in results if item["kind"] == "identity" and item["ok"]), {})
    document = {
        "schema": "arc.aws.graph/v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "account_id": identity.get("Account"),
        "arn": identity.get("Arn"),
        "surfaces": results,
        "summary": {
            "requested": len(selected),
            "available": sum(1 for item in results if item["ok"]),
            "unavailable": sum(1 for item in results if not item["ok"]),
        },
    }
    document.update(_topology(document))
    return document


def _topology(document: dict[str, Any]) -> dict[str, Any]:
    """Normalize service payloads into safe, source-cited nodes and references.

    This intentionally exposes metadata only; it never reads values from a
    secret, object, database item, or configuration body.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen: set[str] = set()
    identity_keys = ("Arn", "ARN", "Id", "ID", "Name", "FunctionName", "StackName", "TableName", "QueueUrl", "BucketName", "RepositoryName", "DomainName")
    for surface in document["surfaces"]:
        if not surface.get("ok"): continue
        payload = surface.get("data", {})
        def visit(value: Any) -> None:
            if isinstance(value, dict):
                identifier = next((str(value[k]) for k in identity_keys if value.get(k)), None)
                if identifier and identifier not in seen:
                    seen.add(identifier)
                    nodes.append({"id": identifier, "kind": surface["kind"], "source": f"aws:{surface['kind']}",
                                  "tags": value.get("Tags", value.get("tags", []))})
                for child in value.values(): visit(child)
            elif isinstance(value, list):
                for child in value: visit(child)
        visit(payload)
    # Tag equality is an evidence-backed weak relationship, not an invented dependency.
    tag_index: dict[tuple[str, str], list[str]] = {}
    for node in nodes:
        tags = node.get("tags") or []
        if isinstance(tags, dict): tags = [{"Key": k, "Value": v} for k, v in tags.items()]
        for tag in tags:
            if isinstance(tag, dict) and tag.get("Key") and tag.get("Value"):
                tag_index.setdefault((str(tag["Key"]), str(tag["Value"])), []).append(node["id"])
    for (key, value), members in tag_index.items():
        if 1 < len(members) <= 50:
            for member in members[1:]: edges.append({"from": members[0], "to": member, "relation": "shared-tag", "evidence": f"{key}={value}"})
    return {"topology": {"root": "CloudFormation and AWS resource/tag discovery", "node_count": len(nodes),
                           "edge_count": len(edges), "coverage": {"drift": "not-collected: requires per-stack read permission", "change_sets": "not-collected: requires per-stack read permission"}},
            "nodes": nodes, "edges": edges}


def _snapshot(document: dict[str, Any]) -> None:
    path = Path(os.environ.get("ARC_AWS_SNAPSHOT", "/srv/home-cloud/arc/aws-topology.json"))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", dir=path.parent, prefix=".aws-topology-", delete=False, encoding="utf-8") as handle:
            json.dump(document, handle, sort_keys=True, default=str); handle.write("\n")
            temp = Path(handle.name)
        temp.chmod(0o600); temp.replace(path)
    except OSError as exc:
        document.setdefault("warnings", []).append(f"snapshot unavailable: {exc}")


def _graph_lock() -> Any:
    """One complete refresh at a time; fail fast instead of piling up TPM reads."""
    path = Path(os.environ.get("ARC_AWS_GRAPH_LOCK", f"/run/user/{os.getuid()}/arc-aws-graph.lock"))
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open("a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        raise RuntimeError("AWS topology refresh already running; use the last snapshot or retry shortly")
    return handle


def main(argv: list[str]) -> int:
    if not argv or argv == ["--help"]:
        print("arc-aws <graph|" + "|".join(OPERATIONS) + ">")
        return 0
    try:
        lock = _graph_lock() if argv == ["graph"] else None
        try:
            document = collect(argv)
            if argv == ["graph"]: _snapshot(document)
        finally:
            if lock: lock.close()
        print(json.dumps(document, indent=2, sort_keys=True, default=str))
        if document["summary"]["available"] == 0: return 75
    except (ValueError, RuntimeError) as exc:
        print(f"arc-aws: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
