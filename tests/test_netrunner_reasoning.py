import http.client
import json
import os
import stat
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from netrunner_gateway.reasoning import (AgentRunner, CodexRunner, agent_arguments, chat_context, codex_arguments,
                                         codex_event, handler_for, text_from_line, toml_string)

TOKEN = "t" * 40

FAKE_AGENT = r'''#!/usr/bin/env python3
import json, os, sys, time
log = os.environ.get("HOME") + "/argv.json"
with open(log, "w") as f:
    json.dump({"argv": sys.argv[1:], "cwd": os.getcwd(), "env": sorted(os.environ)}, f)
prompt = sys.argv[-1]
if "FAIL" in prompt:
    sys.exit(1)
if "LOGGEDOUT" in prompt:
    print(json.dumps({"type": "assistant", "message": {"model": "<synthetic>", "content": [{"type": "text", "text": "Not logged in"}]}}))
    print(json.dumps({"type": "result", "result": "Not logged in", "is_error": False}))
    sys.exit(0)
if "SLOW" in prompt:
    time.sleep(2)
print(json.dumps({"type": "system", "subtype": "init"}))
print(json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "Hello, "}]}}))
print(json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "Hello, I am Stella."}]}}))
print(json.dumps({"type": "result", "result": "Hello, I am Stella.", "is_error": False}))
'''

FAKE_CODEX = r'''#!/usr/bin/env python3
import json, os, sys
prompt = sys.stdin.read()
with open(os.environ.get("HOME") + "/codex-argv.json", "w") as f:
    json.dump({"argv": sys.argv[1:], "cwd": os.getcwd(), "prompt": prompt}, f)
print(json.dumps({"type": "thread.started", "thread_id": "x"}))
print(json.dumps({"type": "turn.started"}))
if "FAIL" in prompt:
    print(json.dumps({"type": "turn.failed", "error": {"message": "401 Unauthorized at /home/q"}}))
    sys.exit(0)
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "I'll run the command now."}}))
print(json.dumps({"type": "item.completed", "item": {"type": "error", "message": "tool disabled"}}))
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "I am Stella, through Codex."}}))
if "NODONE" in prompt:
    sys.exit(0)
print(json.dumps({"type": "turn.completed", "usage": {}}))
'''


class ReasoningTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.agent = Path(self.home) / "agent"
        self.agent.write_text(FAKE_AGENT)
        self.agent.chmod(self.agent.stat().st_mode | stat.S_IXUSR)
        self.runner = AgentRunner(str(self.agent), self.home, max_concurrent=1)
        codex = Path(self.home) / "codex"
        codex.write_text(FAKE_CODEX)
        codex.chmod(codex.stat().st_mode | stat.S_IXUSR)
        self.codex = CodexRunner(str(codex), self.home, slots=self.runner.slots)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(TOKEN, {"claude-code": self.runner, "codex": self.codex}))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method, path, body=None, token=TOKEN, timeout=10):
        c = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=timeout)
        headers = {"Authorization": "Bearer " + token} if token is not None else {}
        data = None if body is None else json.dumps(body).encode()
        if data is not None:
            headers["Content-Type"] = "application/json"
        c.request(method, path, body=data, headers=headers)
        r = c.getresponse()
        raw = r.read()
        c.close()
        return r.status, r.getheader("Content-Type"), raw

    def argv(self):
        return json.loads((Path(self.home) / "argv.json").read_text())

    def chat(self, messages, stream=False):
        return self.request("POST", "/v1/chat/completions", {"model": "claude-code", "messages": messages, "stream": stream})

    def test_every_route_needs_the_token(self):
        for method, path in (("GET", "/v1/models"), ("POST", "/v1/chat/completions")):
            for token in (None, "wrong", TOKEN + "x"):
                status, _, _ = self.request(method, path, {"messages": []} if method == "POST" else None, token=token)
                self.assertEqual(status, 401, (method, path, token))
        self.assertFalse((Path(self.home) / "argv.json").exists(), "nothing ran without the token")

    def test_models(self):
        status, _, raw = self.request("GET", "/v1/models")
        self.assertEqual(status, 200)
        self.assertEqual([m["id"] for m in json.loads(raw)["data"]], ["claude-code", "codex"])

    def test_persona_and_history_reach_the_agent_with_no_tools(self):
        status, _, raw = self.chat([
            {"role": "system", "content": "You are Stella."},
            {"role": "user", "content": "My dog is Rex."},
            {"role": "assistant", "content": "Noted."},
            {"role": "user", "content": "--help What is my dog called?"}])
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["choices"][0]["message"]["content"], "Hello, I am Stella.")
        seen = self.argv()
        argv = seen["argv"]
        self.assertEqual(argv[argv.index("--tools") + 1], "", "no built-in tools")
        self.assertIn("--strict-mcp-config", argv)
        self.assertNotIn("--mcp-config", argv)
        self.assertIn("--no-session-persistence", argv)
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "dontAsk")
        self.assertEqual(argv[argv.index("--system-prompt") + 1], "You are Stella.")
        self.assertEqual(argv[-2], "--", "the prompt is never a flag")
        self.assertIn("Owner: My dog is Rex.", argv[-1])
        self.assertIn("You: Noted.", argv[-1])
        self.assertTrue(argv[-1].endswith("The owner's new message:\n--help What is my dog called?"))
        self.assertTrue(os.path.basename(seen["cwd"]).startswith("nr-reason-"), "empty private working directory")
        self.assertFalse(os.path.exists(seen["cwd"]), "working directory removed afterwards")
        self.assertNotIn("ANTHROPIC_API_KEY", seen["env"])

    def test_streaming_emits_deltas_then_done(self):
        status, ctype, raw = self.chat([{"role": "user", "content": "hi"}], stream=True)
        self.assertEqual(status, 200)
        self.assertEqual(ctype, "text/event-stream")
        events = [l[6:] for l in raw.decode().split("\n") if l.startswith("data: ")]
        self.assertEqual(events[-1], "[DONE]")
        text = "".join(json.loads(e)["choices"][0]["delta"].get("content", "") for e in events[:-1])
        self.assertEqual(text, "Hello, I am Stella.", "deltas are not repeated")

    def test_failures_are_reported_not_faked(self):
        status, _, _ = self.chat([{"role": "user", "content": "FAIL"}])
        self.assertEqual(status, 503)
        status, _, raw = self.chat([{"role": "user", "content": "LOGGEDOUT"}])
        self.assertEqual(status, 503, "a CLI-written message is not a model reply")
        self.assertNotIn(b"Not logged in", raw)
        status, _, raw = self.chat([{"role": "user", "content": "LOGGEDOUT"}], stream=True)
        self.assertEqual(status, 503)
        status, _, _ = self.chat([{"role": "system", "content": "only a system message"}])
        self.assertEqual(status, 400)
        status, _, _ = self.request("POST", "/v1/chat/completions", {"model": "gpt-x", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(status, 404)
        status, _, _ = self.request("POST", "/v1/chat/completions", ["not", "an", "object"])
        self.assertEqual(status, 400)

    def codex_login(self):
        os.makedirs(Path(self.home) / ".codex", exist_ok=True)
        (Path(self.home) / ".codex" / "auth.json").write_text("{}")

    def codex_chat(self, messages, stream=False):
        return self.request("POST", "/v1/chat/completions", {"model": "codex", "messages": messages, "stream": stream})

    def test_codex_refused_before_running_when_not_logged_in(self):
        status, _, _ = self.codex_chat([{"role": "user", "content": "hi"}])
        self.assertEqual(status, 503)
        self.assertFalse((Path(self.home) / "codex-argv.json").exists(), "nothing ran without a Codex login")

    def test_codex_persona_history_and_contained_tools(self):
        self.codex_login()
        status, _, raw = self.codex_chat([
            {"role": "system", "content": 'You are "Stella".\nBe critical.'},
            {"role": "user", "content": "My dog is Rex."},
            {"role": "assistant", "content": "Noted."},
            {"role": "user", "content": "--help What is my dog called?"}])
        self.assertEqual(status, 200)
        body = json.loads(raw)
        self.assertEqual(body["model"], "codex")
        self.assertEqual(body["choices"][0]["message"]["content"], "I am Stella, through Codex.", "only the final message")
        seen = json.loads((Path(self.home) / "codex-argv.json").read_text())
        argv = seen["argv"]
        self.assertEqual(argv[:2], ["exec", "--json"])
        self.assertEqual(argv[-1], "-", "the prompt comes from stdin, never argv")
        self.assertEqual(argv[argv.index("--sandbox") + 1], "read-only")
        for flag in ("--ephemeral", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check"):
            self.assertIn(flag, argv)
        disabled = {argv[i + 1] for i, a in enumerate(argv) if a == "--disable"}
        for feature in ("shell_tool", "unified_exec", "code_mode_host", "apps", "browser_use", "computer_use",
                        "plugins", "multi_agent", "hooks"):
            self.assertIn(feature, disabled)
        self.assertIn('approval_policy="never"', argv)
        self.assertIn('web_search="disabled"', argv)
        self.assertIn('developer_instructions="You are \\"Stella\\".\\u000ABe critical."', argv)
        self.assertNotIn("Rex", " ".join(argv), "history never travels in argv")
        self.assertIn("Owner: My dog is Rex.", seen["prompt"])
        self.assertTrue(seen["prompt"].endswith("The owner's new message:\n--help What is my dog called?"))
        self.assertTrue(os.path.basename(seen["cwd"]).startswith("nr-reason-"))

    def test_codex_failures_are_reported_not_faked(self):
        self.codex_login()
        status, _, raw = self.codex_chat([{"role": "user", "content": "FAIL"}])
        self.assertEqual(status, 503)
        self.assertNotIn(b"/home/q", raw)
        self.assertEqual(self.codex_chat([{"role": "user", "content": "NODONE"}])[0], 503, "an unfinished turn is no reply")
        status, ctype, raw = self.codex_chat([{"role": "user", "content": "hi"}], stream=True)
        self.assertEqual(status, 200)
        events = [l[6:] for l in raw.decode().split("\n") if l.startswith("data: ")]
        self.assertEqual("".join(json.loads(e)["choices"][0]["delta"].get("content", "") for e in events[:-1]),
                         "I am Stella, through Codex.")

    def test_concurrency_is_bounded(self):
        results = []
        slow = threading.Thread(target=lambda: results.append(self.chat([{"role": "user", "content": "SLOW"}])[0]))
        slow.start()
        import time
        time.sleep(0.5)
        self.assertEqual(self.chat([{"role": "user", "content": "hi"}])[0], 429)
        slow.join()
        self.assertEqual(results, [200])


class RenderingTests(unittest.TestCase):
    def test_single_turn_is_just_the_message(self):
        self.assertEqual(chat_context([{"role": "user", "content": "hi"}]), (None, "hi"))

    def test_oldest_turns_dropped_first(self):
        msgs = [{"role": "user", "content": "a" * 50}, {"role": "assistant", "content": "b" * 50},
                {"role": "user", "content": "new"}]
        system, prompt = chat_context(msgs, max_characters=70)
        self.assertNotIn("a" * 50, prompt)
        self.assertIn("b" * 50, prompt)

    def test_malformed_messages(self):
        self.assertEqual(chat_context("x"), (None, None))
        self.assertEqual(chat_context([1, 2]), (None, None))

    def test_arguments_and_parsing(self):
        args = agent_arguments("/bin/agent", None, "-x")
        self.assertNotIn("--system-prompt", args)
        self.assertEqual(args[-2:], ["--", "-x"])
        self.assertEqual(text_from_line('{"type":"result","is_error":true,"result":"secret path /x"}'),
                         ("[reasoning unavailable: the agent reported an error]", True))
        self.assertIsNone(text_from_line("not json"))
        self.assertIn("--include-partial-messages", args)
        delta = '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}}'
        self.assertEqual(text_from_line(delta), ("Hi", "delta"))
        thinking = '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"x"}}}'
        self.assertIsNone(text_from_line(thinking))
        self.assertEqual(codex_arguments("/bin/codex", None)[-1], "-")
        self.assertFalse(any(a.startswith("developer_instructions") for a in codex_arguments("/bin/codex", None)))
        self.assertIsNone(codex_event('{"type":"item.completed","item":{"type":"command_execution","text":"x"}}'))
        self.assertEqual(codex_event('{"type":"turn.failed"}'), ("failed", None))
        self.assertEqual(toml_string('a"b\\c\n\x7f'), '"a\\"b\\\\c\\u000A\\u007F"')


if __name__ == "__main__":
    unittest.main()
