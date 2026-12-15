"""ARC Explore Mode: a guided, simulated tour of how ARC works, separate from the operating desktop.

Everything shown is simulated with fixture data. This window has no client, token, runtime,
model or network access: it imports only the Explore content and simulation modules, so
opening it cannot start a worker, contact a server or change saved state.

Run it on its own with ``python -m arc_cli.portfolio_explore``, or from the desktop preview's
"Explore ARC" button.
"""
from __future__ import annotations

import argparse
import tkinter as tk
from tkinter import ttk

from . import attribution
from . import explore_content as C
from . import explore_sim as S
from .portfolio_graph import CATALOG, STAGES

BG = "#0b0f10"
PANEL = "#12181b"
RAISED = "#1a2226"
LINE = "#2b363b"
TEXT = "#d9e4e6"
MUTED = "#8a9a9f"
ACCENT = "#3ddc97"
WARN = "#f2b84b"
BAD = "#ff6b6b"
STATE_COLOURS = {"pending": LINE, "done": ACCENT, "waiting": WARN, "failed": BAD}
SIM_TAG = "Simulated · nothing here is real or sent anywhere"


class Explore:
    """The Explore window. ``master`` is a Tk root or a Toplevel; ``on_exit`` runs on Exit."""

    def __init__(self, master, on_exit=None):
        self.master = master
        self.on_exit = on_exit or master.destroy
        self.depth = tk.StringVar(value="simple")
        self.chapter = C.CHAPTERS[0]["id"]
        self.note = None
        master.title("ARC Explore — simulated")
        master.configure(bg=BG)
        master.geometry("1200x800")
        master.minsize(1180, 790)
        self._style()

        top = tk.Frame(master, bg=BG, padx=16, pady=10)
        top.pack(fill="x")
        tk.Label(top, text="EXPLORE", bg=BG, fg=TEXT, font=("TkFixedFont", 16, "bold")).pack(side="left")
        tk.Label(top, text="_ARC", bg=BG, fg=ACCENT, font=("TkFixedFont", 16, "bold")).pack(side="left")
        tk.Label(top, text=SIM_TAG, bg=RAISED, fg=WARN, padx=10, pady=3).pack(side="left", padx=16)
        tk.Button(top, text="Exit Explore", command=self.exit, **self._button(primary=True)).pack(side="right")
        depths = tk.Frame(top, bg=BG)
        depths.pack(side="right", padx=12)
        tk.Label(depths, text="Detail:", bg=BG, fg=MUTED).pack(side="left", padx=(0, 6))
        for key, label, _hint in C.DEPTHS:
            tk.Radiobutton(depths, text=label, value=key, variable=self.depth, command=self.render,
                           indicatoron=False, bg=PANEL, fg=TEXT, selectcolor=RAISED, activebackground=RAISED,
                           activeforeground=ACCENT, relief="flat", padx=10, pady=3, highlightthickness=1,
                           highlightbackground=LINE).pack(side="left")

        # CPAL-1.0 section 14 / Exhibit B: attribution stays visible in this window too.
        credit = tk.Frame(master, bg=BG, padx=16, pady=6)
        credit.pack(side="bottom", fill="x")
        tk.Label(credit, text=attribution.PHRASE, bg=BG, fg=TEXT, font=("TkDefaultFont", 10, "bold")).pack(side="left")
        tk.Label(credit, text=f"{attribution.COPYRIGHT} · {attribution.URL} · {attribution.LICENSE_ID}",
                 bg=BG, fg=MUTED).pack(side="left", padx=10)

        body = tk.Frame(master, bg=BG)
        body.pack(fill="both", expand=True, padx=16)
        self.nav = tk.Frame(body, bg=BG, width=220)
        self.nav.pack(side="left", fill="y")
        self.nav_buttons = {}
        for i, c in enumerate(C.CHAPTERS):
            b = tk.Button(self.nav, text=f"{i + 1:02d}  {c['title']}", anchor="w", width=20,
                          command=lambda cid=c["id"]: self.go(cid), **self._button())
            b.pack(fill="x", pady=1)
            self.nav_buttons[c["id"]] = b
        self.side = tk.Frame(body, bg=PANEL, width=256, padx=14, pady=12, highlightthickness=1, highlightbackground=LINE)
        self.side.pack(side="right", fill="y")
        self.side.pack_propagate(False)
        self.stage = tk.Frame(body, bg=BG, padx=14)
        self.stage.pack(side="left", fill="both", expand=True)
        master.bind("<Escape>", lambda _e: self.exit())
        self.render()

    # ---- frame ----------------------------------------------------------------------------
    def _style(self):
        style = ttk.Style(self.master)
        style.configure("X.Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT, rowheight=24)
        style.configure("X.Treeview.Heading", background=RAISED, foreground=TEXT)
        style.configure("X.TCombobox", fieldbackground=PANEL)

    @staticmethod
    def _button(primary=False):
        return {"bg": ACCENT if primary else PANEL, "fg": BG if primary else TEXT, "activebackground": RAISED,
                "activeforeground": ACCENT, "relief": "flat", "padx": 10, "pady": 4, "highlightthickness": 1,
                "highlightbackground": LINE, "cursor": "hand2"}

    def exit(self):
        self.on_exit()

    def go(self, chapter_id):
        self.chapter = chapter_id
        self.note = None
        self.render()

    def explain(self, title, text, evidence=(), shared=False):
        self.note = {"title": title, "text": text, "evidence": evidence, "shared": shared}
        self._render_side()

    def explain_term(self, term_id):
        t = C.term(term_id)
        self.explain(t["term"], t["text"], shared=t["shared"])

    def render(self):
        for cid, b in self.nav_buttons.items():
            b.configure(fg=ACCENT if cid == self.chapter else TEXT)
        for w in self.stage.winfo_children():
            w.destroy()
        index = [c["id"] for c in C.CHAPTERS].index(self.chapter)
        chapter = C.CHAPTERS[index]
        tk.Label(self.stage, text=chapter["kicker"].upper(), bg=BG, fg=ACCENT, font=("TkFixedFont", 10)).pack(anchor="w")
        tk.Label(self.stage, text=chapter["title"], bg=BG, fg=TEXT, font=("TkDefaultFont", 20, "bold")).pack(anchor="w")
        for i, para in enumerate(C.layers(chapter["intro"], self.depth.get())):
            tk.Label(self.stage, text=para, bg=BG, fg=TEXT if i == 0 else MUTED, wraplength=600, justify="left",
                     font=("TkDefaultFont", 12 if i == 0 else 11)).pack(anchor="w", pady=(6, 0))
        area = tk.Frame(self.stage, bg=BG)
        area.pack(fill="both", expand=True, pady=12)
        getattr(self, f"chapter_{self.chapter}")(area)
        pager = tk.Frame(self.stage, bg=BG)
        pager.pack(fill="x", side="bottom", pady=8)
        if index > 0:
            prev = C.CHAPTERS[index - 1]
            tk.Button(pager, text=f"← {prev['title']}", command=lambda: self.go(prev["id"]), **self._button()).pack(side="left")
        if index + 1 < len(C.CHAPTERS):
            nxt = C.CHAPTERS[index + 1]
            tk.Button(pager, text=f"{nxt['title']} →", command=lambda: self.go(nxt["id"]), **self._button(primary=True)).pack(side="right")
        else:
            tk.Button(pager, text="Finish", command=self.exit, **self._button(primary=True)).pack(side="right")
        self._render_side()

    def _render_side(self):
        for w in self.side.winfo_children():
            w.destroy()
        wrap = 226
        if not self.note:
            tk.Label(self.side, text="HOW TO EXPLORE", bg=PANEL, fg=ACCENT, font=("TkFixedFont", 10)).pack(anchor="w")
            for line in ("Select cards, diagram parts and glossary words to have them explained here.",
                         "Use Simple, Detailed and Technical to choose how deep explanations go.",
                         "Every demonstration uses fixture data and is labelled simulated. Nothing here contacts a server, model or worker."):
                tk.Label(self.side, text=line, bg=PANEL, fg=MUTED, wraplength=wrap, justify="left").pack(anchor="w", pady=4)
            return
        n = self.note
        tk.Label(self.side, text="EXPLAINED", bg=PANEL, fg=ACCENT, font=("TkFixedFont", 10)).pack(anchor="w")
        tk.Label(self.side, text=n["title"], bg=PANEL, fg=TEXT, font=("TkDefaultFont", 14, "bold"),
                 wraplength=wrap, justify="left").pack(anchor="w", pady=(2, 4))
        if n["shared"]:
            tk.Label(self.side, text="shared with NetRunner", bg=RAISED, fg=ACCENT, padx=6).pack(anchor="w")
        text = n["text"] if isinstance(n["text"], dict) else {"simple": n["text"]}
        for i, para in enumerate(C.layers(text, self.depth.get())):
            tk.Label(self.side, text=para, bg=PANEL, fg=TEXT if i == 0 else MUTED, wraplength=wrap,
                     justify="left").pack(anchor="w", pady=4)
        for e in n["evidence"]:
            label, meaning = C.EVIDENCE[e]
            tk.Label(self.side, text=f"■ {label}: {meaning}", bg=PANEL, fg=ACCENT if e != "planned" else MUTED,
                     wraplength=wrap, justify="left").pack(anchor="w")
        if self.depth.get() != "technical" and (text.get("detailed") or text.get("technical")):
            nxt = "detailed" if self.depth.get() == "simple" else "technical"
            tk.Button(self.side, text="Tell me more", command=lambda: (self.depth.set(nxt), self.render()),
                      **self._button()).pack(anchor="w", pady=(10, 2))
        tk.Button(self.side, text="Close", command=lambda: (setattr(self, "note", None), self._render_side()),
                  **self._button()).pack(anchor="w", pady=2)

    # ---- small parts ----------------------------------------------------------------------
    def _sim(self, parent):
        tk.Label(parent, text="SIMULATED", bg=RAISED, fg=WARN, font=("TkFixedFont", 9), padx=6).pack(anchor="w", pady=(0, 6))

    def _terms(self, parent, ids):
        row = tk.Frame(parent, bg=BG)
        row.pack(anchor="w", pady=4)
        tk.Label(row, text="Words here:", bg=BG, fg=MUTED).grid(row=0, column=0, sticky="w")
        for i, tid in enumerate(ids):
            tk.Button(row, text=C.term(tid)["term"], command=lambda t=tid: self.explain_term(t), bg=BG, fg=ACCENT,
                      relief="flat", activebackground=BG, activeforeground=TEXT, cursor="hand2", padx=4,
                      font=("TkDefaultFont", 11, "underline")).grid(row=i // 4, column=1 + i % 4, sticky="w")

    def _cards(self, parent, items, columns=3):
        grid = tk.Frame(parent, bg=BG)
        grid.pack(fill="x", pady=4)
        for i, (title, body, action) in enumerate(items):
            b = tk.Button(grid, text=f"{title}\n{body}", command=action, anchor="nw", justify="left", wraplength=500 // columns,
                          height=4, **self._button())
            b.grid(row=i // columns, column=i % columns, sticky="nsew", padx=3, pady=3)
        for c in range(columns):
            grid.columnconfigure(c, weight=1)
        return grid

    def _flow(self, parent, items, columns=5):
        """Buttons laid out in rows, so a long set wraps instead of widening the window."""
        grid = tk.Frame(parent, bg=BG)
        grid.pack(anchor="w", pady=4)
        for i, (text, action) in enumerate(items):
            tk.Button(grid, text=text, command=action, anchor="w", **self._button()).grid(
                row=i // columns, column=i % columns, sticky="ew", padx=2, pady=2)
        return grid

    def _result(self, parent):
        var = tk.StringVar()
        tk.Label(parent, textvariable=var, bg=PANEL, fg=TEXT, wraplength=580, justify="left", padx=10, pady=8,
                 anchor="w").pack(fill="x", pady=6)
        return var

    # ---- chapters -------------------------------------------------------------------------
    def chapter_tour(self, area):
        self._cards(area, [(name, text, lambda n=name, t=text: self.explain(n, t)) for name, text in C.PRINCIPLES])
        tk.Label(area, text="ARC is not a foundation model, an operating-system replacement, or a shell handed to an AI.",
                 bg=BG, fg=MUTED, wraplength=640, justify="left").pack(anchor="w", pady=8)
        self._terms(area, ("arc", "authority", "graph", "evidence", "simulated", "netrunner"))
        tk.Button(area, text="Start: follow a graph →", command=lambda: self.go("graph"), **self._button(primary=True)).pack(anchor="w", pady=8)

    def chapter_graph(self, area):
        self._sim(area)
        controls = tk.Frame(area, bg=BG)
        controls.pack(fill="x")
        names = list(CATALOG)
        labels = [f"{n}: {CATALOG[n][0]}" for n in names]
        scenario = tk.StringVar(value=labels[0])
        variant = tk.StringVar(value="normal")
        ttk.Combobox(controls, textvariable=scenario, values=labels, state="readonly", width=48).pack(side="left")
        variants = tk.Frame(area, bg=BG)
        variants.pack(fill="x", pady=6)
        for i, (key, label) in enumerate(S.VARIANTS.items()):
            tk.Radiobutton(variants, text=label, value=key, variable=variant, bg=BG, fg=TEXT, selectcolor=PANEL,
                           activebackground=BG, activeforeground=ACCENT).grid(row=i // 2, column=i % 2, sticky="w", padx=(0, 16))
        canvas = tk.Canvas(area, height=120, bg=BG, highlightthickness=0)
        canvas.pack(fill="x", pady=6)
        status = self._result(area)
        receipts = tk.Listbox(area, height=4, bg=PANEL, fg=MUTED, font=("TkFixedFont", 10), relief="flat",
                              highlightthickness=1, highlightbackground=LINE)
        receipts.pack(fill="x")
        state = {"frames": [], "i": 0}

        def draw():
            frame = state["frames"][state["i"]]
            canvas.delete("all")
            w = max(canvas.winfo_width(), 560)
            step = w / len(STAGES)
            for i, s in enumerate(STAGES):
                x0 = i * step + 6
                colour = STATE_COLOURS[frame["states"][s]]
                tag = f"stage-{s}"
                canvas.create_rectangle(x0, 30, x0 + step - 22, 90, outline=colour, width=2, fill=PANEL, tags=tag)
                canvas.create_text(x0 + 10, 50, text=s, fill=TEXT, anchor="w", font=("TkDefaultFont", 11, "bold"), tags=tag)
                canvas.create_text(x0 + 10, 72, text=frame["states"][s], fill=colour, anchor="w", tags=tag)
                if s == "execute":
                    canvas.create_text(x0 + 10, 18, text="needs approval", fill=WARN, anchor="w", font=("TkDefaultFont", 9))
                if i:
                    canvas.create_line(x0 - 20, 60, x0 - 2, 60, fill=LINE, arrow="last")
                canvas.tag_bind(tag, "<Button-1>", lambda _e, st=s: self.explain(st, {"simple": stage_note(st)}))
            status.set(f"Step {state['i'] + 1} of {len(state['frames'])} · status: {frame['status']}\n{frame['text']}")
            receipts.delete(0, "end")
            for e in frame["events"]:
                receipts.insert("end", f"{e['node']:<18} {e['hash'][:16]}  ← {(e['previous'] or 'start')[:16]}")

        def reset(*_):
            name = names[labels.index(scenario.get())]
            state["frames"] = S.run_frames(name, variant.get())
            state["i"] = 0
            draw()

        def forward():
            if state["i"] + 1 < len(state["frames"]):
                state["i"] += 1
                draw()

        buttons = tk.Frame(area, bg=BG)
        buttons.pack(fill="x", pady=6)
        tk.Button(buttons, text="Next step", command=forward, **self._button(primary=True)).pack(side="left")
        tk.Button(buttons, text="Restart", command=reset, **self._button()).pack(side="left", padx=6)
        self._terms(area, ("graph", "approval", "evaluation", "end-condition", "receipt"))
        scenario.trace_add("write", reset)
        variant.trace_add("write", reset)
        canvas.bind("<Configure>", lambda _e: state["frames"] and draw())
        reset()

    def chapter_orchestration(self, area):
        self._sim(area)
        d = C.ORCHESTRATION
        sx, sy = 600 / 760, 340 / 430
        canvas = tk.Canvas(area, width=600, height=350, bg=BG, highlightthickness=0)
        canvas.pack(anchor="w")
        at = {n[0]: (n[3] * sx, n[4] * sy + 4) for n in d["nodes"]}
        for a, b in d["links"]:
            canvas.create_line(*at[a], *at[b], fill=LINE, arrow="last", width=1.5)
        for nid, label, sub, *_xy in d["nodes"]:
            tag = f"node-{nid}"
            x, y = at[nid]
            canvas.create_rectangle(x - 66, y - 22, x + 66, y + 22, fill=PANEL, outline=ACCENT if nid == "human" else LINE, width=2, tags=tag)
            canvas.create_text(x, y - 7, text=label, fill=TEXT, font=("TkDefaultFont", 11, "bold"), tags=tag)
            canvas.create_text(x, y + 10, text=sub, fill=MUTED, font=("TkDefaultFont", 9), tags=tag)
            canvas.tag_bind(tag, "<Button-1>", lambda _e, i=nid, l=label: self.explain(l, d["notes"][i]))
        tk.Label(area, text="Select a part above, or use the loop the roles follow:", bg=BG, fg=MUTED).pack(anchor="w")
        self._flow(area, [(f"{i + 1} {step}", lambda s=step: self.explain(s.capitalize(), C.LOOP_NOTES[s]))
                          for i, step in enumerate(C.LOOP)], columns=4)

    def chapter_factories(self, area):
        tk.Label(area, text="One lifecycle for: " + " · ".join(C.FACTORY_KINDS), bg=BG, fg=MUTED).pack(anchor="w")
        outcomes = {key: (title, text) for key, title, text in C.FACTORY_OUTCOMES}
        self._cards(area, [(title, text, lambda t=title, x=text: self.explain(t, x)) for _k, title, text in C.FACTORY_OUTCOMES], columns=2)
        self._sim(area)
        tk.Label(area, text="What happens to one piece of work:", bg=BG, fg=TEXT).pack(anchor="w")
        events = (("reported", "A program reports success"), ("checked", "The independent check passes"),
                  ("check-failed", "The independent check fails"), ("silent", "Nothing is heard for days"))

        def show(k):
            outcome, text = S.FACTORY_EVENTS[k]
            result.set(f"Classified as: {outcomes[outcome][0]}\n{text}")

        self._flow(area, [(label, lambda k=key: show(k)) for key, label in events], columns=2)
        result = self._result(area)
        result.set("Choose what happens to see how ARC classifies it.")
        self._terms(area, ("factory", "receipt", "evaluation", "evidence"))

    def chapter_tools(self, area):
        self._sim(area)
        tk.Label(area, text="Ask for something. ARC answers from its registry, or says it cannot.", bg=BG, fg=TEXT).pack(anchor="w")
        requests = [r for r, _c in C.SAMPLE_REQUESTS]
        choice = tk.StringVar(value=requests[0])
        ttk.Combobox(area, textvariable=choice, values=requests, state="readonly", width=48).pack(anchor="w", pady=6)
        result = self._result(area)

        def show(*_):
            found = S.match_request(choice.get())
            if found is None:
                result.set("No registered command does this. ARC does not improvise one, and no shell is offered as a fallback.")
            else:
                command, effect, summary = found
                gate = {"observe": "Open: observing changes nothing.", "record": "Writes to ARC's own history.",
                        "mutate": "Needs an actor allowed to change things.",
                        "consequential": "Needs approval of the exact request.",
                        "destructive": "Needs bound approval, an exact target and a recovery path."}[effect]
                result.set(f"Registered command: {command}\n“{summary}”\nEffect: {effect}. {gate}")

        choice.trace_add("write", show)
        show()
        tk.Label(area, text="Effects, from least to most consequential:", bg=BG, fg=MUTED).pack(anchor="w", pady=(10, 2))
        self._flow(area, [(label, lambda l=label, t=text: self.explain(l, t)) for _k, label, text in C.EFFECTS])
        self._terms(area, ("registry", "effect", "authority"))

    def chapter_artifacts(self, area):
        self._flow(area, [(f"{i + 1} {name}", lambda n=name, t=text: self.explain(n, t))
                          for i, (name, text) in enumerate(C.LIBRARY_CHAIN)], columns=4)
        tk.Label(area, text="The last step loops back: what is learned about an artifact changes confidence in the capability.",
                 bg=BG, fg=MUTED, wraplength=600, justify="left").pack(anchor="w", pady=6)
        self._sim(area)
        tk.Label(area, text="Bring in a new tool from outside:", bg=BG, fg=TEXT).pack(anchor="w")
        stage = tk.IntVar(value=0)
        approved = tk.BooleanVar(value=False)
        row = tk.Frame(area, bg=BG)
        row.pack(anchor="w", pady=4)
        label = tk.Label(row, bg=RAISED, fg=WARN, padx=8, width=14)
        label.pack(side="left")
        result = self._result(area)

        def refresh():
            label.configure(text=S.ARTIFACT_STAGES[stage.get()])
            result.set("Advance it through intake, or try to use it now.")

        def advance():
            stage.set(min(stage.get() + 1, len(S.ARTIFACT_STAGES) - 1))
            refresh()

        def use():
            _ok, text = S.may_run_artifact(S.ARTIFACT_STAGES[stage.get()], approved.get())
            result.set(text)

        tk.Button(row, text="Next intake step", command=advance, **self._button()).pack(side="left", padx=4)
        tk.Button(row, text="Try to use it", command=use, **self._button(primary=True)).pack(side="left", padx=4)
        row2 = tk.Frame(area, bg=BG)
        row2.pack(anchor="w")
        tk.Checkbutton(row2, text="A person approved using it", variable=approved, bg=BG, fg=TEXT, selectcolor=PANEL,
                       activebackground=BG).pack(side="left")
        tk.Button(row2, text="Start over", command=lambda: (stage.set(0), approved.set(False), refresh()), **self._button()).pack(side="left", padx=8)
        refresh()
        self._terms(area, ("artifact", "library", "approval"))

    def chapter_governance(self, area):
        self._sim(area)
        actor = tk.StringVar(value=C.ACTORS[0][0])
        effect = tk.StringVar(value="observe")
        approved = tk.BooleanVar(value=False)
        grid = tk.Frame(area, bg=BG)
        grid.pack(anchor="w")
        tk.Label(grid, text="Who is acting", bg=BG, fg=MUTED).grid(row=0, column=0, sticky="w")
        tk.Label(grid, text="What it would change", bg=BG, fg=MUTED).grid(row=0, column=1, sticky="w", padx=(24, 0))
        for i, (key, label, ceiling) in enumerate(C.ACTORS):
            tk.Radiobutton(grid, text=f"{label} (up to {ceiling})", value=key, variable=actor, bg=BG, fg=TEXT,
                           selectcolor=PANEL, activebackground=BG).grid(row=i + 1, column=0, sticky="w")
        for i, (key, label, _t) in enumerate(C.EFFECTS):
            tk.Radiobutton(grid, text=label, value=key, variable=effect, bg=BG, fg=TEXT, selectcolor=PANEL,
                           activebackground=BG).grid(row=i + 1, column=1, sticky="w", padx=(24, 0))
        tk.Checkbutton(grid, text="A person approved this exact request", variable=approved, bg=BG, fg=TEXT,
                       selectcolor=PANEL, activebackground=BG).grid(row=4, column=0, sticky="w")
        result = self._result(area)

        def decide(*_):
            outcome, text = S.govern(actor.get(), effect.get(), approved.get())
            result.set({"refused": "Refused. ", "needs-approval": "Waiting. ", "allowed": ""}[outcome] + text)

        for v in (actor, effect, approved):
            v.trace_add("write", decide)
        decide()

        tk.Label(area, text="An approval covers one exact request:", bg=BG, fg=TEXT).pack(anchor="w", pady=(10, 2))
        approved_request = {"command": "lifecycle.reboot", "target": "web-01", "requester": "operator"}
        tk.Label(area, text="Approved: restart web-01, requested by operator", bg=BG, fg=MUTED).pack(anchor="w")
        row = tk.Frame(area, bg=BG)
        row.pack(anchor="w", pady=4)
        target = tk.StringVar(value="web-01")
        tk.Label(row, text="Now restart:", bg=BG, fg=TEXT).pack(side="left")
        tk.Entry(row, textvariable=target, bg=PANEL, fg=TEXT, insertbackground=TEXT, width=16, relief="flat").pack(side="left", padx=6)
        bound = self._result(area)

        def check(*_):
            current = dict(approved_request, target=target.get())
            if S.approval_covers(approved_request, current):
                bound.set(f"Covered. Fingerprint {S.request_fingerprint(**current)[:16]} matches the approval.")
            else:
                bound.set(f"Not covered. Fingerprint {S.request_fingerprint(**current)[:16]} differs from "
                          f"{S.request_fingerprint(**approved_request)[:16]}. A new approval is needed.")

        target.trace_add("write", check)
        check()
        self._terms(area, ("authority", "effect", "approval"))

    def chapter_verification(self, area):
        self._sim(area)
        events = S.run_frames("workspace")[-1]["events"]
        state = {"events": events}
        box = tk.Listbox(area, height=7, bg=PANEL, fg=TEXT, font=("TkFixedFont", 10), relief="flat",
                         highlightthickness=1, highlightbackground=LINE, exportselection=False)
        box.pack(fill="x")
        result = self._result(area)

        def show():
            box.delete(0, "end")
            for e in state["events"]:
                marker = " (edited)" if e["payload"].get("edited") else ""
                box.insert("end", f"{e['node']:<18} {e['hash'][:16]}  ← {(e['previous'] or 'start')[:16]}{marker}")
            ok = S.chain_valid(state["events"])
            result.set("Chain intact: every receipt matches its fingerprint and links to the one before." if ok else
                       "Chain broken: an edited receipt no longer matches its fingerprint, so the evidence is rejected.")

        def edit():
            sel = box.curselection()
            state["events"] = S.tamper(state["events"], sel[0] if sel else 3)
            show()

        row = tk.Frame(area, bg=BG)
        row.pack(anchor="w", pady=4)
        tk.Button(row, text="Quietly edit the selected receipt", command=edit, **self._button()).pack(side="left")
        tk.Button(row, text="Restore", command=lambda: (state.update(events=events), show()), **self._button()).pack(side="left", padx=6)
        show()
        tk.Label(area, text="What ARC has actually verified (from the README):", bg=BG, fg=TEXT).pack(anchor="w", pady=(10, 2))
        tree = ttk.Treeview(area, columns=("evidence", "open"), height=5, style="X.Treeview")
        tree.heading("#0", text="Area")
        tree.heading("evidence", text="Evidence")
        tree.heading("open", text="Still to verify")
        tree.column("#0", width=160)
        tree.column("evidence", width=170)
        tree.column("open", width=280)
        for i, c in enumerate(C.CAPABILITIES):
            tree.insert("", "end", iid=str(i), text=c["area"], values=(", ".join(C.EVIDENCE[e][0] for e in c["evidence"]), c["open"]))
        tree.pack(fill="x")

        def pick(_e):
            sel = tree.selection()
            if sel:
                c = C.CAPABILITIES[int(sel[0])]
                self.explain(c["area"], {"simple": c["contains"], "detailed": "Still to verify: " + c["open"]}, c["evidence"])

        tree.bind("<<TreeviewSelect>>", pick)
        self._terms(area, ("receipt", "evidence", "evaluation"))

    def chapter_glossary(self, area):
        tree = ttk.Treeview(area, columns=("meaning",), height=16, style="X.Treeview")
        tree.heading("#0", text="Term")
        tree.heading("meaning", text="Meaning")
        tree.column("#0", width=170)
        tree.column("meaning", width=440)
        for t in C.VOCABULARY:
            tree.insert("", "end", iid=t["id"], text=t["term"] + ("  · shared" if t["shared"] else ""), values=(t["text"]["simple"],))
        tree.pack(fill="both", expand=True)
        tree.bind("<<TreeviewSelect>>", lambda _e: tree.selection() and self.explain_term(tree.selection()[0]))


def stage_note(stage):
    return {
        "observe": "Record the input exactly as found, with a fingerprint.",
        "discover": "Name the capability the work needs.",
        "plan": "Record the stages and their order as part of the receipt.",
        "execute": "Run the registered action. Only this stage needs approval, because only it changes anything.",
        "verify": "Check the result against the original input, separately from whoever did the work.",
        "reconcile": "Record the verified result. Only now is the run finished.",
    }[stage]


def open_window(master):
    """Open Explore as a separate window over the desktop preview, leaving its state untouched."""
    window = tk.Toplevel(master)
    return Explore(window, on_exit=window.destroy)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="build every chapter once and exit (needs a display)")
    args = parser.parse_args(argv)
    root = tk.Tk()
    explore = Explore(root)
    if args.check:
        for c in C.CHAPTERS:
            explore.go(c["id"])
            root.update_idletasks()
            root.update()
        root.destroy()
        print("explore: every chapter rendered")
        return 0
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
