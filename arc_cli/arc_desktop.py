"""ARC Desktop: the human-facing control surface for an ARC runtime, over AIP 0.1 only.

Desktop is the control surface, not the control authority. It holds no objective, plan, approval
or evidence state of its own: everything on screen is fetched from the runtime through
``arc_cli.aip_client`` and every change is an AIP request the runtime may refuse. Closing Desktop
interrupts nothing on the runtime.

Credentials live in Desktop's own key-service vault (``desktop_credentials``). The ``session``
credential reads and submits work. Deciding approvals needs a separate ``decide`` credential; until
the human-approval flow lands, this window shows each approval request in full but does not send
decisions.

    python -m arc_cli.arc_desktop
    python -m arc_cli.arc_desktop --self-test report.json
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import sys
import tempfile
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk
from uuid import uuid4

from . import attribution, desktop_model
from .aip_client import AIPClient, AIPError, check_origin
from .desktop_credentials import CredentialError, DesktopCredentials

POLL_MS = 2000
STEP_COLOURS = {"done": "#2e7d32", "running": "#1565c0", "failed": "#c62828", "pending": "#9e9e9e", "skipped": "#bdbdbd"}
VERDICT_COLOURS = {"pass": "#2e7d32", "fail": "#c62828", None: "#9e9e9e"}


def state_directory() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    d = base / "ARC Desktop"
    d.mkdir(parents=True, mode=0o700, exist_ok=True)
    return d


class Desktop:
    def __init__(self, root: tk.Tk, credentials: DesktopCredentials):
        self.root, self.creds = root, credentials
        self.client: AIPClient | None = None
        self.health: desktop_model.RuntimeHealth | None = None
        self.capabilities: list[dict] = []
        self.objectives: dict[str, dict] = {}
        self.order: list[str] = []
        self.selected: str | None = None
        self.events: dict[str, tuple[str | None, list, list]] = {}
        self.scope = desktop_model.DesktopScope()
        self._artifacts = {}
        self.mutation_pending = False
        self.inflight = False
        self.results: queue.Queue = queue.Queue()

        root.title("ARC Desktop")
        root.geometry("1180x760")
        root.minsize(900, 560)
        self._build()
        root.after(100, self._drain)
        root.after(POLL_MS, self._poll)

    # ---- layout -----------------------------------------------------------------------------
    def _build(self):
        top = ttk.Frame(self.root, padding=(12, 10))
        top.pack(fill="x")
        ttk.Label(top, text="ARC", font=("TkDefaultFont", 20, "bold")).pack(side="left")
        self.status = tk.StringVar(value="Not connected")
        ttk.Label(top, textvariable=self.status).pack(side="left", padx=16)
        ttk.Button(top, text="Refresh", command=self.refresh).pack(side="right", padx=3)
        ttk.Button(top, text="Connect to a runtime…", command=self.connect_dialog).pack(side="right", padx=3)

        # CPAL-1.0 section 14 / Exhibit B: attribution is shown from launch and stays visible.
        credit = ttk.Frame(self.root, padding=(12, 0, 12, 8))
        credit.pack(side="bottom", fill="x")
        ttk.Label(credit, text=attribution.PHRASE, font=("TkDefaultFont", 11, "bold")).pack(side="left")
        ttk.Label(credit, text=f"{attribution.COPYRIGHT} · {attribution.URL} · {attribution.LICENSE_ID}").pack(side="left", padx=10)

        body = ttk.Panedwindow(self.root, orient="horizontal")
        body.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        left, centre, right = (ttk.Frame(body, padding=6) for _ in range(3))
        body.add(left, weight=2)
        body.add(centre, weight=4)
        body.add(right, weight=3)

        ttk.Label(left, text="Objectives", font=("TkDefaultFont", 12, "bold")).pack(anchor="w")
        self.tree = ttk.Treeview(left, columns=("state",), show="tree headings", selectmode="browse", height=20)
        self.tree.heading("#0", text="Title")
        self.tree.heading("state", text="State")
        self.tree.column("state", width=150, stretch=False)
        self.tree.tag_configure("needs", foreground="#b26a00")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._choose)
        ttk.Button(left, text="New objective…", command=self.new_objective).pack(fill="x", pady=(6, 0))
        ttk.Button(left, text="Cancel selected", command=self.cancel).pack(fill="x", pady=2)

        tabs = ttk.Notebook(centre)
        tabs.pack(fill="both", expand=True)
        self.overview = self._text(tabs, "Overview")
        self.timeline = self._text(tabs, "Timeline")
        art = ttk.Frame(tabs)
        tabs.add(art, text="Artifacts")
        self.artifact_list = ttk.Treeview(art, columns=("type", "bytes"), show="tree headings", height=6)
        for col, title in (("#0", "Name"), ("type", "Media type"), ("bytes", "Bytes")):
            self.artifact_list.heading(col, text=title)
        self.artifact_list.pack(fill="x")
        self.artifact_list.bind("<<TreeviewSelect>>", self._open_artifact)
        self.artifact_view = tk.Text(art, wrap="word", state="disabled")
        self.artifact_view.pack(fill="both", expand=True, pady=(6, 0))
        self.evidence_view = self._text(tabs, "Evidence")
        self.runtime_view = self._text(tabs, "Runtime")
        self.conversation_view = self._text(tabs, "Conversation")
        self._write(self.conversation_view, "Conversations with planners need an AIP conversation extension, "
                                            "which is being agreed with ARC Runtime. Until then, start work as an objective.")

        ttk.Label(right, text="Graph", font=("TkDefaultFont", 12, "bold")).pack(anchor="w")
        self.canvas = tk.Canvas(right, height=300, background="white", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        ttk.Label(right, text="Approval", font=("TkDefaultFont", 12, "bold")).pack(anchor="w", pady=(8, 0))
        self.approval_view = tk.Text(right, wrap="word", height=12, state="disabled")
        self.approval_view.pack(fill="both", expand=True)
        self.approval_note = tk.StringVar(value="")
        ttk.Label(right, textvariable=self.approval_note, wraplength=320, foreground="#555").pack(anchor="w", pady=(4, 0))

    def _text(self, tabs, title):
        frame = ttk.Frame(tabs)
        tabs.add(frame, text=title)
        widget = tk.Text(frame, wrap="word", state="disabled")
        widget.pack(fill="both", expand=True)
        return widget

    @staticmethod
    def _write(widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", text)
        widget.configure(state="disabled")

    # ---- background work --------------------------------------------------------------------
    def _run(self, fn, done, *, selection_bound=False, failed=None):
        """Deliver only results belonging to the current runtime/selection."""
        stamp = self.scope.capture(selection_bound)
        def task():
            try:
                self.results.put((stamp, done, failed, fn(), None))
            except (AIPError, CredentialError, OSError, ValueError, KeyError) as e:
                self.results.put((stamp, done, failed, None, str(e)))
        threading.Thread(target=task, daemon=True).start()

    def _drain(self):
        try:
            while True:
                stamp, done, failed, value, error = self.results.get_nowait()
                if not self.scope.accepts(stamp):
                    continue
                if error is not None:
                    self.status.set(f"{self._where()} · {error}")
                    if failed:
                        failed()
                else:
                    done(value)
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _clear_detail(self):
        for widget in (self.overview, self.timeline, self.evidence_view, self.artifact_view, self.approval_view):
            self._write(widget, "")
        self.approval_note.set("")
        self._artifacts = {}
        self.artifact_list.delete(*self.artifact_list.get_children())
        self.canvas.delete("all")

    def _select_objective(self, oid):
        self.scope.select()
        self.selected = oid
        self.inflight = False
        self._clear_detail()

    def _reset_connection(self):
        self.scope.reconnect()
        self.client = self.health = None
        self.capabilities = []
        self.objectives, self.order, self.selected, self.events = {}, [], None, {}
        self.inflight = self.mutation_pending = False
        self.tree.delete(*self.tree.get_children())
        self._write(self.runtime_view, "")
        self._clear_detail()

    def _poll(self):
        if self.client and not self.inflight:
            self.refresh()
        self.root.after(POLL_MS, self._poll)

    def _where(self):
        return self.health.origin if self.health else "Not connected"

    # ---- connecting -------------------------------------------------------------------------
    def connect_dialog(self):
        base = simpledialog.askstring("Connect", "Runtime address (HTTPS, or loopback HTTP through an SSH tunnel)",
                                      initialvalue="http://127.0.0.1:8771", parent=self.root)
        if not base:
            return
        try:
            origin = check_origin(base)
        except AIPError as e:
            return messagebox.showerror("Connect", e.message, parent=self.root)
        if not self.creds.has(origin, "session"):
            token = simpledialog.askstring("Session credential", "ARC client token for this runtime (stored in your keychain)",
                                           show="•", parent=self.root)
            if not token:
                return
            try:
                self.creds.save(origin, "session", token)
            except CredentialError as e:
                return messagebox.showerror("Session credential", str(e), parent=self.root)
        self.connect(origin)

    def connect(self, origin: str):
        if self.mutation_pending:
            return
        client = AIPClient(origin, self.creds.source(origin, "session"))
        self._reset_connection()

        def probe():
            manifest = client.connect()
            caps = client.capabilities()
            client.objectives()  # proves the credential before the window says "connected"
            return client, desktop_model.runtime_health(origin, manifest, caps), caps, client.session()
        self.status.set(f"Connecting to {origin}…")
        self._run(probe, self._connected)

    def _connected(self, value):
        self.client, self.health, caps, session = value
        self.capabilities = caps
        self.objectives, self.order, self.selected, self.events = {}, [], None, {}
        h = self.health
        self.status.set(f"{h.origin} · {h.runtime} · {h.profile} · {h.transport}")
        lines = [f"Runtime: {h.runtime}", f"Address: {h.origin}", f"Transport: {h.transport}",
                 f"Profile: {h.profile} ({h.profile_note})", f"Features: {', '.join(h.features)}", "",
                 "Capabilities by strongest effect: " + ", ".join(f"{e} {n}" for e, n in h.capabilities_by_effect)]
        if h.unavailable:
            lines.append("Unavailable: " + ", ".join(h.unavailable))
        cred_lines, cred_warnings = desktop_model.credential_summary(session, time.time())
        lines += [""] + cred_lines + [f"Warning: {w}" for w in cred_warnings]
        lines += ["", "Credentials on this machine:",
                  f"  session: {'stored' if self.creds.has(h.origin, 'session') else 'none'}",
                  f"  decide: {'stored' if self.creds.has(h.origin, 'decide') else 'none'}", ""]
        lines += [f"Warning: {w}" for w in h.warnings]
        lines += ["", "Capabilities:"] + [f"  {c['id']} · {c['effect']} · {c['availability']} · {c['title']}" for c in caps]
        self._write(self.runtime_view, "\n".join(lines))
        self.refresh()

    # ---- reading ----------------------------------------------------------------------------
    def refresh(self):
        if not self.client or self.inflight:
            return
        self.inflight = True
        client, selected = self.client, self.selected
        cursor, known, known_gaps = self.events.get(selected, (None, [], [])) if selected else (None, [], [])

        def collect():
            objs = client.objectives()
            detail = None
            if selected and any(o["id"] == selected for o in objs):
                obj = next(o for o in objs if o["id"] == selected)
                new, after, gaps = [], cursor, list(known_gaps)
                seq = known[-1]["seq"] + 1 if known else 1
                seen_cursors = {after}
                for _ in range(20):
                    page = client.events(selected, after, 200, expect_seq=seq)
                    new += page.events
                    gaps += page.gaps
                    if not page.events:
                        break
                    if page.next in seen_cursors:
                        raise AIPError(0, "protocol", "event cursor did not advance")
                    seen_cursors.add(page.next)
                    after, seq = page.next, page.events[-1]["seq"] + 1
                detail = (obj, after, known + new, gaps, client.artifacts(selected), client.evidence(selected), bool(page.events))
            return objs, detail
        self._run(collect, self._refreshed, selection_bound=True,
                  failed=lambda: setattr(self, "inflight", False))

    def _refreshed(self, value):
        self.inflight = False
        objs, detail = value
        self.objectives = {o["id"]: o for o in objs}
        rows = desktop_model.sort_rows([desktop_model.objective_row(o) for o in objs])
        self.order = [r.id for r in rows]
        self.tree.delete(*self.tree.get_children())
        for r in rows:
            self.tree.insert("", "end", iid=r.id, text=r.title, values=(r.label,), tags=("needs",) if r.needs_you else ())
        if self.selected in self.objectives:
            self.tree.selection_set(self.selected)
        if self.selected and self.selected not in self.objectives:
            self._select_objective(None)
        elif detail and detail[0]["id"] == self.selected:
            self._show(*detail)

    def _choose(self, _event=None):
        sel = self.tree.selection()
        if sel and sel[0] != self.selected:
            self._select_objective(sel[0])
            self.refresh()

    def _show(self, obj, cursor, events, gaps, artifacts, evidence, more_events=False):
        self.events[obj["id"]] = (cursor, events, gaps)
        row = desktop_model.objective_row(obj)
        lines = [obj["title"], f"State: {row.label}", f"Id: {obj['id']}", f"Acceptance digest: {obj['acceptance_digest']}",
                 f"Iterations: {obj['iterations']}", "", "Acceptance criteria:"]
        lines += [f"  {c['id']}: {c['description']}" for c in obj["acceptance"]]
        if obj["blockers"]:
            lines += ["", "Blockers:"] + [f"  {b['kind']}: {b.get('detail', '')}" for b in obj["blockers"]]
        self._write(self.overview, "\n".join(lines))
        text = desktop_model.timeline(events)
        if more_events:
            text.insert(0, "History is still loading; more events may be available.")
        if gaps:
            text.insert(0, f"WARNING: the runtime's event sequence has gaps {gaps}; this history is incomplete.")
        self._write(self.timeline, "\n".join(text) or "No events yet.")
        self._write(self.evidence_view, json.dumps(evidence, indent=2) if evidence else "No evidence recorded yet.")
        self.artifact_list.delete(*self.artifact_list.get_children())
        self._artifacts = {a["id"]: a for a in artifacts}
        for a in artifacts:
            self.artifact_list.insert("", "end", iid=a["id"], text=a["name"], values=(a["media_type"], a["bytes"]))
        self._draw(desktop_model.graph(obj, evidence))
        requests = desktop_model.approval_requests(obj, evidence)
        self._write(self.approval_view, "\n\n".join("\n".join(r.lines()) for r in requests) or "Nothing is waiting for you.")
        self.approval_note.set("Decisions are made with a separate approval credential. Sending them from "
                               "Desktop arrives with the human-approval flow; this view shows the exact request."
                               if requests else "")

    def _draw(self, g: desktop_model.Graph):
        c = self.canvas
        c.delete("all")
        y = 16
        if g.unplanned:
            c.create_text(12, y, anchor="w", text="No plan: the runtime has not planned this objective.", fill="#555")
            y += 28
        else:
            c.create_text(12, y, anchor="w", text=f"Plan revision {g.revision}", font=("TkDefaultFont", 10, "bold"))
            y += 22
            for i, s in enumerate(g.steps):
                colour = STEP_COLOURS.get(s.state, "#9e9e9e")
                c.create_oval(14, y - 7, 28, y + 7, fill=colour, outline="")
                c.create_text(38, y, anchor="w", text=f"{s.title} · {s.state}" + (f" · {s.detail}" if s.detail else ""))
                if i < len(g.steps) - 1:
                    c.create_line(21, y + 8, 21, y + 20, fill="#bbb")
                y += 28
        y += 6
        c.create_text(12, y, anchor="w", text="Acceptance", font=("TkDefaultFont", 10, "bold"))
        y += 22
        for cid, desc, verdict in g.criteria:
            c.create_rectangle(14, y - 7, 28, y + 7, fill=VERDICT_COLOURS.get(verdict, "#9e9e9e"), outline="")
            c.create_text(38, y, anchor="w", text=f"{cid}: {verdict or 'no evidence yet'} · {desc}", width=max(200, c.winfo_width() - 50))
            y += 28

    def _open_artifact(self, _event=None):
        sel = self.artifact_list.selection()
        if not sel or not self.client:
            return
        art = self._artifacts.get(sel[0])
        if art is None:
            return
        client = self.client

        def fetch():
            return art, client.artifact_bytes(art)

        def show(value):
            art, data = value
            if self.artifact_list.selection() != (art["id"],) or self._artifacts.get(art["id"]) != art:
                return
            head = f"{art['name']} · {art['media_type']} · {art['bytes']} bytes · {art['sha256']} (verified)\n\n"
            if art["media_type"].startswith("text/") or art["media_type"] == "application/json":
                body = data.decode("utf-8", errors="replace")
            else:
                body = "(binary content is not displayed)"
            self._write(self.artifact_view, head + body)
        self._run(fetch, show, selection_bound=True)

    # ---- changing ---------------------------------------------------------------------------
    def new_objective(self):
        if not self.client or self.mutation_pending:
            return
        client = self.client
        stamp = self.scope.capture()
        dialog = ObjectiveDialog(self.root, [c["id"] for c in self.capabilities if c["availability"] == "available"])
        request = dialog.result
        if not request or not self.scope.accepts(stamp) or self.mutation_pending:
            return
        self.mutation_pending = True

        def created(obj):
            self.mutation_pending = False
            self._select_objective(obj["id"])
            self.refresh()
        self._run(lambda: client.submit(request), created,
                  failed=lambda: setattr(self, "mutation_pending", False))

    def cancel(self):
        if not (self.client and self.selected) or self.mutation_pending:
            return
        client, oid = self.client, self.selected
        stamp = self.scope.capture(True)
        obj = self.objectives.get(oid)
        if not obj or not messagebox.askyesno("Cancel objective", f"Cancel “{obj['title']}”? The runtime stops its work on it.", parent=self.root):
            return
        if not self.scope.accepts(stamp) or self.mutation_pending:
            return
        self.mutation_pending = True
        def cancelled(_):
            self.mutation_pending = False
            self.refresh()
        self._run(lambda: client.cancel(oid), cancelled,
                  failed=lambda: setattr(self, "mutation_pending", False))


class ObjectiveDialog(simpledialog.Dialog):
    """Title, intent, one acceptance criterion and an effect ceiling: the minimum AIP request."""

    def __init__(self, parent, capabilities):
        self.capabilities = capabilities
        self.result = None
        super().__init__(parent, "New objective")

    def body(self, master):
        self.fields = {}
        for row, (key, label) in enumerate((("title", "Title"), ("intent", "What should be true when this is done?"),
                                            ("criterion", "How will we know? (acceptance criterion)"))):
            ttk.Label(master, text=label).grid(row=row, column=0, sticky="w", pady=2)
            entry = ttk.Entry(master, width=60)
            entry.grid(row=row, column=1, pady=2)
            self.fields[key] = entry
        ttk.Label(master, text="Checked by capability").grid(row=3, column=0, sticky="w")
        self.capability = tk.StringVar(value=self.capabilities[0] if self.capabilities else "")
        ttk.Combobox(master, textvariable=self.capability, values=self.capabilities, width=58).grid(row=3, column=1, pady=2)
        ttk.Label(master, text="Strongest effect allowed").grid(row=4, column=0, sticky="w")
        self.effect = tk.StringVar(value="record")
        ttk.Combobox(master, textvariable=self.effect, values=desktop_model.EFFECT_ORDER, state="readonly", width=20).grid(row=4, column=1, sticky="w")
        return self.fields["title"]

    def validate(self):
        values = {k: e.get().strip() for k, e in self.fields.items()}
        if not all(values.values()) or not self.capability.get().strip():
            messagebox.showerror("New objective", "Every field is needed.", parent=self)
            return False
        self.result = build_request(values["title"], values["intent"], values["criterion"], self.capability.get().strip(), self.effect.get())
        return True


def build_request(title, intent, criterion, capability, max_effect, client_request_id=None) -> dict:
    return {"client_request_id": client_request_id or str(uuid4()), "title": title[:200], "intent": intent,
            "acceptance": [{"id": "done", "description": criterion, "check": {"kind": "capability", "capability": capability}}],
            "authority": {"max_effect": max_effect}}


# ---- self-test -------------------------------------------------------------------------------
def self_test(report: Path) -> int:
    """A real window against a fixture runtime: connect, submit, see the approval, close, and
    confirm the runtime kept the objective (closing Desktop interrupts nothing)."""
    from . import aip_server
    from .aip_tokens import Registry
    from .keyservice import Protector

    class Memory(Protector):
        name, protection = "self-test-memory", "memory"

        def __init__(self):
            super().__init__("self-test", {})
            self.held = {}

        def seal(self, ref, value):
            self.held[ref] = value
            return ref.encode()

        def unseal(self, ref, blob):
            return self.held[ref]

    result = {"window_created": False, "connected": False, "approval_shown": False, "decision_sent": False,
              "survives_close": False}
    with tempfile.TemporaryDirectory(prefix="arc-desktop-self-test-") as tmp:
        tmp = Path(tmp)
        reg = Registry(tmp / "clients.db", create=True)
        _, token = reg.issue("ARC Desktop self-test", ["objectives:read-all", "objectives:write"], 3600, "human")
        reg.close()
        server, stop = aip_server.start(tmp / "aip.db", tmp / "clients.db")
        try:
            origin = f"http://127.0.0.1:{server.server_address[1]}"
            creds = DesktopCredentials(tmp / "desktop", Memory())
            creds.save(origin, "session", token)
            root = tk.Tk()
            app = Desktop(root, creds)
            result["window_created"] = True

            def pump(until, wait=20.0):
                deadline = time.time() + wait
                while time.time() < deadline:
                    root.update()
                    if until():
                        return True
                    time.sleep(0.02)
                return False

            app.connect(origin)
            result["connected"] = pump(lambda: app.health is not None)
            req = build_request("Self-test objective", "The fixture demonstration runs.", "Its deterministic check passes.",
                                "fixture.continuity", "record")
            app._run(lambda: app.client.submit(req), lambda obj: setattr(app, "selected", obj["id"]))
            pump(lambda: app.selected is not None)
            result["approval_shown"] = pump(lambda: (app.refresh() or True) and "Request hash: sha256:" in app.approval_view.get("1.0", "end"))
            oid = app.selected
            root.destroy()
            probe = AIPClient(origin, lambda: token)
            result["survives_close"] = probe.objective(oid)["state"] == "awaiting_approval"
        finally:
            stop()
    report.write_text(json.dumps(result), encoding="utf-8")
    return 0 if all(v for k, v in result.items() if k != "decision_sent") and not result["decision_sent"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="ARC Desktop: the control surface for an ARC runtime, over AIP.")
    parser.add_argument("--connect", help="runtime address to connect to at launch")
    parser.add_argument("--self-test", type=Path, help="run a window against a fixture runtime and write a report")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test(args.self_test)
    root = tk.Tk()
    app = Desktop(root, DesktopCredentials(state_directory()))
    if args.connect:
        origin = check_origin(args.connect)
        if app.creds.has(origin, "session"):
            app.connect(origin)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
