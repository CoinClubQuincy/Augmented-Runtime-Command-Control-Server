"""Opt-in NetRunner reasoning endpoint: a chat-completions surface over locally installed,
unmodified agent CLIs (Claude Code; optionally Codex), run with no tools. Bind loopback behind an authenticated TLS proxy.

NetRunner's assistant persona lives on the user's device; this endpoint is one of the reasoning
resources it may use. It therefore carries the caller's whole conversation: the system message
becomes the agent's system prompt (so the persona holds whichever model answers) and earlier
turns travel ahead of the new message. The same rendering is used by the NetRunner Mac gateway.

Security properties (each is tested):
  * every request needs the bearer token (compared in constant time); the token is read from an
    owner-only file, never from the command line or environment;
  * reasoning only: the agent runs with no built-in tools, no MCP servers (not even the
    operator's), no session files, in an empty private working directory, stdin closed;
  * the prompt is always the final argument after ``--`` (Codex: on stdin), never a flag;
  * Codex runs with every tool route disabled, a read-only sandbox, no user config or rules,
    no session files; a missing Codex login is refused before anything runs;
  * bounded: request body, history size, reply size, run time and concurrent runs.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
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
CODEX_MODEL = "codex"
# Codex tool routes, all disabled: a tool call then fails closed inside Codex.
CODEX_DISABLED = ("shell_tool", "unified_exec", "apps", "browser_use", "browser_use_external",
                  "browser_use_full_cdp_access", "computer_use", "image_generation", "plugins",
                  "remote_plugin", "plugin_sharing", "multi_agent", "hooks", "goals", "in_app_browser",
                  "code_mode_host", "skill_mcp_dependency_install", "skill_search", "tool_suggest",
                  "workspace_dependencies", "shell_snapshot", "personality")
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
    args = [executable, "-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages",
            "--tools", "", "--strict-mcp-config", "--permission-mode", "dontAsk",
            "--no-session-persistence"]
    if system:
        args += ["--system-prompt", system]
    return args + ["--", prompt]


def toml_string(value):
    """A TOML basic string for a ``-c key=value`` override."""
    out = []
    for ch in value:
        if ch in '"\\':
            out.append("\\" + ch)
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\u%04X" % ord(ch))
        elif 0xD800 <= ord(ch) <= 0xDFFF:
            out.append("\uFFFD")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def codex_arguments(executable, system):
    """Codex argv; the prompt is written to stdin (the trailing ``-``)."""
    args = [executable, "exec", "--json", "--ephemeral", "--skip-git-repo-check", "--ignore-user-config",
            "--ignore-rules", "--sandbox", "read-only", "-c", 'approval_policy="never"',
            "-c", 'web_search="disabled"']
    for feature in CODEX_DISABLED:
        args += ["--disable", feature]
    if system:
        args += ["-c", "developer_instructions=" + toml_string(system)]
    return args + ["-"]


def codex_event(line):
    """("message", text) | ("done", None) | ("failed", None) | None for one Codex JSON line."""
    try:
        event = json.loads(line)
    except ValueError:
        return None
    if not isinstance(event, dict):
        return None
    kind = event.get("type")
    if kind == "item.completed":
        item = event.get("item") or {}
        if isinstance(item, dict) and item.get("type") == "agent_message" and isinstance(item.get("text"), str):
            return ("message", item["text"])
        return None
    if kind == "turn.completed":
        return ("done", None)
    if kind == "turn.failed":
        return ("failed", None)
    return None


DELTA = "delta"  # text_from_line's second value for a streamed partial chunk


def text_from_line(line):
    """(text, final) from one stream-json line, or None."""
    try:
        event = json.loads(line)
    except ValueError:
        return None
    if not isinstance(event, dict):
        return None
    if event.get("type") == "stream_event":
        inner = event.get("event") or {}
        delta = inner.get("delta") if isinstance(inner, dict) else None
        if isinstance(delta, dict) and inner.get("type") == "content_block_delta" and delta.get("type") == "text_delta":
            text = delta.get("text")
            return (text, DELTA) if isinstance(text, str) and text else None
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


def trace(message):
    """Content-free timing diagnostics to the service journal (never prompt or reply text)."""
    print(f"[reasoning] {message}", file=sys.stderr, flush=True)


def trace_event(line, started):
    try:
        event = json.loads(line)
    except ValueError:
        return
    if not isinstance(event, dict):
        return
    kind = event.get("type")
    detail = event.get("subtype") or ""
    if kind == "stream_event":
        inner = event.get("event") or {}
        name = inner.get("type") if isinstance(inner, dict) else None
        if name in ("content_block_delta", "ping", None):
            return  # per-token chunks: summarized by the run's end line instead
        block = (inner.get("content_block") or {}).get("type", "") if isinstance(inner.get("content_block"), dict) else ""
        detail = f"{name} {block}".strip()
    if kind == "assistant":
        message = event.get("message") or {}
        types = [c.get("type") for c in (message.get("content") or []) if isinstance(c, dict)]
        detail = ",".join(str(t) for t in types)
    elif kind == "result":
        detail = f"{detail} is_error={event.get('is_error')} api_ms={event.get('duration_api_ms')} turns={event.get('num_turns')}"
    elif kind == "system" and detail not in ("init",):
        detail = f"{detail} keys={sorted(k for k in event if k not in ('session_id', 'uuid'))}"
    trace(f"+{time.monotonic() - started:.1f}s {kind} {detail}")


def child_environment(home):
    env = {"HOME": home, "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
           "DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
    return env


class AgentRunner:
    """Runs the agent CLI once per request and yields reply text."""

    def __init__(self, executable, home, max_concurrent=2, slots=None):
        self.executable = executable
        self.home = home
        self.slots = slots or threading.BoundedSemaphore(max_concurrent)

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
        emitted, final, size, streamed = "", None, 0, False
        started = time.monotonic()
        trace(f"run start system={len(system or '')}c prompt={len(prompt)}c")
        try:
            for line in proc.stdout:
                trace_event(line, started)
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
                if is_final == DELTA:
                    streamed = True
                    emitted += text
                    on_text(text[:MAX_REPLY])
                    continue
                if is_final:
                    final = text
                    continue
                if streamed:
                    continue  # whole messages repeat text already streamed as deltas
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
        trace(f"run end +{time.monotonic() - started:.1f}s streamed={streamed} chars={len(emitted)} final={final is not None}")
        if final is not None and not emitted:
            on_text(final[:MAX_REPLY])
            emitted = final
        if not emitted:
            raise AgentError()
        return emitted[:MAX_REPLY]


class CodexRunner(AgentRunner):
    """Runs Codex (signed in with the owner's ChatGPT subscription) once per request."""

    def logged_in(self):
        return os.path.isfile(os.path.join(self.home, ".codex", "auth.json"))

    def _run(self, system, prompt, on_text, work):
        if not self.logged_in():
            raise AgentError()
        proc = subprocess.Popen(codex_arguments(self.executable, system), cwd=work,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=child_environment(self.home), text=True, bufsize=1)
        timer = threading.Timer(RUN_TIMEOUT, proc.kill)
        timer.start()
        last, done, size = None, False, 0
        try:
            try:
                proc.stdin.write(prompt)
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                raise AgentError()
            for line in proc.stdout:
                size += len(line)
                if size > 8 * MAX_REPLY:
                    proc.kill()
                    break
                parsed = codex_event(line)
                if parsed is None:
                    continue
                kind, text = parsed
                if kind == "message":
                    last = text  # earlier messages are progress notes; the last one is the reply
                elif kind == "done":
                    done = True
                elif kind == "failed":
                    proc.kill()
                    raise AgentError()
            proc.wait(timeout=10)
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
        if not done or not last:
            raise AgentError()
        on_text(last[:MAX_REPLY])
        return last[:MAX_REPLY]


class BusyError(Exception):
    pass


class AgentError(Exception):
    pass


def handler_for(token, runners):
    if not isinstance(runners, dict):
        runners = {MODEL: runners}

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
                return self.reply(200, {"object": "list", "data": [
                    {"id": m, "object": "model", "owned_by": "netrunner"} for m in runners]})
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
            model = body.get("model", MODEL)
            runner = runners.get(model) if isinstance(model, str) else None
            if runner is None:
                return self.reply(404, {"error": {"message": "unknown model"}})
            system, prompt = chat_context(body.get("messages"))
            if prompt is None:
                return self.reply(400, {"error": {"message": "no user message"}})
            stream = body.get("stream") is True
            created, rid = int(time.time()), "chatcmpl-" + uuid.uuid4().hex
            if stream:
                return self.stream(runner, model, system, prompt, created, rid)
            try:
                text = runner.run(system, prompt, lambda _t: None)
            except BusyError:
                return self.reply(429, {"error": {"message": "busy"}})
            except (AgentError, OSError, subprocess.SubprocessError):
                return self.reply(503, {"error": {"message": "reasoning unavailable"}})
            self.reply(200, {"id": rid, "object": "chat.completion", "created": created, "model": model,
                             "choices": [{"index": 0, "finish_reason": "stop",
                                          "message": {"role": "assistant", "content": text}}]})

        def stream(self, runner, model, system, prompt, created, rid):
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
                chunk = {"id": rid, "object": "chat.completion.chunk", "created": created, "model": model,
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
    parser.add_argument("--codex", type=Path, help="absolute path of the Codex CLI (optional; adds model 'codex')")
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--max-concurrent", type=int, default=2)
    args = parser.parse_args()
    if not args.agent.is_absolute() or not os.access(args.agent, os.X_OK):
        parser.error("--agent must be an absolute path to an executable")
    token = read_private(args.token_file)
    if len(token) < 32 or any(c.isspace() for c in token):
        parser.error("endpoint token must be at least 32 non-whitespace characters")
    if args.codex is not None and (not args.codex.is_absolute() or not os.access(args.codex, os.X_OK)):
        parser.error("--codex must be an absolute path to an executable")
    home = os.environ.get("HOME", "/nonexistent")
    slots = threading.BoundedSemaphore(args.max_concurrent)
    runners = {MODEL: AgentRunner(str(args.agent), home, slots=slots)}
    if args.codex is not None:
        runners[CODEX_MODEL] = CodexRunner(str(args.codex), home, slots=slots)
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler_for(token, runners)) as server:
        server.daemon_threads = True
        server.serve_forever()


if __name__ == "__main__":
    main()
