"""Opt-in NetRunner reasoning endpoint: a chat-completions surface over a locally installed,
unmodified agent CLI, run with no tools. Bind loopback behind an authenticated TLS proxy.

NetRunner's assistant persona lives on the user's device; this endpoint is one of the reasoning
resources it may use. It therefore carries the caller's whole conversation: the system message
becomes the agent's system prompt (so the persona holds whichever model answers) and earlier
turns travel ahead of the new message. The same rendering is used by the NetRunner Mac gateway.

Security properties (each is tested):
  * every request needs the bearer token (compared in constant time); the token is read from an
    owner-only file, never from the command line or environment;
  * reasoning only: the agent runs with no built-in tools, no MCP servers (not even the
    operator's), no session files, in an empty private working directory, stdin closed;
  * the prompt is always the final argument after ``--``, never a flag;
  * bounded: request body, history size, reply size, run time and concurrent runs.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .server import read_private

MAX_BODY = 1024 * 1024
MAX_HISTORY = 120_000
MAX_REPLY = 512 * 1024
RUN_TIMEOUT = 300
MODEL = "claude-code"
SYNTHETIC = object()


def chat_context(messages, max_characters=MAX_HISTORY):
    """(system prompt or None, prompt) from chat-completion messages. Earlier turns precede the
    new message, oldest dropped first past the bound. None prompt: no user message."""
    def text(m):
        content = m.get("content")
        return content.strip() if isinstance(content, str) else ""
    if not isinstance(messages, list) or not all(isinstance(m, dict) for m in messages):
        return None, None
    system = "\n\n".join(t for t in (text(m) for m in messages if m.get("role") in ("system", "developer")) if t)
    turns = [m for m in messages if m.get("role") in ("user", "assistant")]
    last_user = max((i for i, m in enumerate(turns) if m.get("role") == "user"), default=None)
    if last_user is None or not text(turns[last_user]):
        return (system[:max_characters] or None), None
    earlier = [("Owner: " if m.get("role") == "user" else "You: ") + text(m) for m in turns[:last_user]]
    while len(earlier) > 1 and len("\n\n".join(earlier)) > max_characters:
        earlier.pop(0)
    prompt = text(turns[last_user])
    if earlier:
        prompt = ("Earlier in this conversation:\n\n" + "\n\n".join(earlier)
                  + "\n\nThe owner's new message:\n" + prompt)
    return (system[:max_characters] or None), prompt


def agent_arguments(executable, system, prompt):
    args = [executable, "-p", "--output-format", "stream-json", "--verbose",
            "--tools", "", "--strict-mcp-config", "--permission-mode", "dontAsk",
            "--no-session-persistence"]
    if system:
        args += ["--system-prompt", system]
    return args + ["--", prompt]


def text_from_line(line):
    """(text, final) from one stream-json line, or None."""
    try:
        event = json.loads(line)
    except ValueError:
        return None
    if not isinstance(event, dict):
        return None
    if event.get("type") == "assistant":
        message = event.get("message") or {}
        if not isinstance(message, dict):
            return None
        if message.get("model") == "<synthetic>":
            # Written by the CLI itself (e.g. "Not logged in"), not by a model: never a reply.
            return (SYNTHETIC, True)
        content = message.get("content") or []
        parts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
        joined = "".join(p for p in parts if isinstance(p, str))
        return (joined, False) if joined else None
    if event.get("type") == "result":
        if event.get("is_error"):
            return ("[reasoning unavailable: the agent reported an error]", True)
        result = event.get("result")
        return (result if isinstance(result, str) else "", True)
    return None


def child_environment(home):
    env = {"HOME": home, "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
           "DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
    return env


class AgentRunner:
    """Runs the agent CLI once per request and yields reply text."""

    def __init__(self, executable, home, max_concurrent=2):
        self.executable = executable
        self.home = home
        self.slots = threading.BoundedSemaphore(max_concurrent)

    def run(self, system, prompt, on_text):
        if not self.slots.acquire(blocking=False):
            raise BusyError()
        try:
            work = tempfile.mkdtemp(prefix="nr-reason-")
            os.chmod(work, 0o700)
            try:
                return self._run(system, prompt, on_text, work)
            finally:
                shutil.rmtree(work, ignore_errors=True)
        finally:
            self.slots.release()

    def _run(self, system, prompt, on_text, work):
        proc = subprocess.Popen(agent_arguments(self.executable, system, prompt), cwd=work,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=child_environment(self.home), text=True, bufsize=1)
        timer = threading.Timer(RUN_TIMEOUT, proc.kill)
        timer.start()
        emitted, final, size = "", None, 0
        try:
            for line in proc.stdout:
                size += len(line)
                if size > 8 * MAX_REPLY:
                    proc.kill()
                    break
                parsed = text_from_line(line)
                if parsed is None:
                    continue
                text, is_final = parsed
                if text is SYNTHETIC:
                    proc.kill()
                    raise AgentError()
                if is_final:
                    final = text
                    continue
                # assistant events carry whole messages; emit only what is new
                if text.startswith(emitted):
                    delta = text[len(emitted):]
                else:
                    delta = ("\n\n" if emitted else "") + text
                emitted += delta
                if delta:
                    on_text(delta[:MAX_REPLY])
            proc.wait(timeout=10)
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
        if final is not None and not emitted:
            on_text(final[:MAX_REPLY])
            emitted = final
        if not emitted:
            raise AgentError()
        return emitted[:MAX_REPLY]


class BusyError(Exception):
    pass


class AgentError(Exception):
    pass


def handler_for(token, runner):

    class Handler(BaseHTTPRequestHandler):
        server_version = "NetRunnerReasoning"
        sys_version = ""

        def log_message(self, fmt, *args):  # never log request content
            pass

        def reply(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def authenticated(self):
            import hmac
            expected = token
            supplied = self.headers.get("Authorization", "")
            return bool(expected) and hmac.compare_digest(supplied.encode(), ("Bearer " + expected).encode())

        def do_GET(self):
            if not self.authenticated():
                return self.reply(401, {"error": {"message": "unauthorized"}})
            if self.path.rstrip("/") in ("/v1/models", "/models"):
                return self.reply(200, {"object": "list", "data": [{"id": MODEL, "object": "model", "owned_by": "netrunner"}]})
            return self.reply(404, {"error": {"message": "not found"}})

        def do_POST(self):
            if not self.authenticated():
                return self.reply(401, {"error": {"message": "unauthorized"}})
            if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
                return self.reply(404, {"error": {"message": "not found"}})
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if not 0 < length <= MAX_BODY:
                    raise ValueError
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError
            except (ValueError, TypeError):
                return self.reply(400, {"error": {"message": "invalid request"}})
            if body.get("model", MODEL) != MODEL:
                return self.reply(404, {"error": {"message": "unknown model"}})
            system, prompt = chat_context(body.get("messages"))
            if prompt is None:
                return self.reply(400, {"error": {"message": "no user message"}})
            stream = body.get("stream") is True
            created, rid = int(time.time()), "chatcmpl-" + uuid.uuid4().hex
            if stream:
                return self.stream(system, prompt, created, rid)
            try:
                text = runner.run(system, prompt, lambda _t: None)
            except BusyError:
                return self.reply(429, {"error": {"message": "busy"}})
            except (AgentError, OSError, subprocess.SubprocessError):
                return self.reply(503, {"error": {"message": "reasoning unavailable"}})
            self.reply(200, {"id": rid, "object": "chat.completion", "created": created, "model": MODEL,
                             "choices": [{"index": 0, "finish_reason": "stop",
                                          "message": {"role": "assistant", "content": text}}]})

        def stream(self, system, prompt, created, rid):
            started = False

            def start():
                nonlocal started
                if not started:
                    started = True
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()

            def send(delta, finish=None):
                start()
                chunk = {"id": rid, "object": "chat.completion.chunk", "created": created, "model": MODEL,
                         "choices": [{"index": 0, "delta": ({"content": delta} if delta else {}), "finish_reason": finish}]}
                self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
                self.wfile.flush()

            try:
                runner.run(system, prompt, send)
            except BusyError:
                if not started:
                    return self.reply(429, {"error": {"message": "busy"}})
            except (AgentError, OSError, subprocess.SubprocessError):
                if not started:
                    return self.reply(503, {"error": {"message": "reasoning unavailable"}})
            send("", "stop")
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            self.close_connection = True

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-file", type=Path, required=True, help="owner-only file holding the endpoint token")
    parser.add_argument("--agent", required=True, type=Path, help="absolute path of the agent CLI")
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--max-concurrent", type=int, default=2)
    args = parser.parse_args()
    if not args.agent.is_absolute() or not os.access(args.agent, os.X_OK):
        parser.error("--agent must be an absolute path to an executable")
    token = read_private(args.token_file)
    if len(token) < 32 or any(c.isspace() for c in token):
        parser.error("endpoint token must be at least 32 non-whitespace characters")
    runner = AgentRunner(str(args.agent), os.environ.get("HOME", "/nonexistent"), args.max_concurrent)
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler_for(token, runner)) as server:
        server.daemon_threads = True
        server.serve_forever()


if __name__ == "__main__":
    main()
