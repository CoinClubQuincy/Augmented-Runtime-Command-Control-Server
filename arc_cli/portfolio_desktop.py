"""Lightweight native desktop prototype for the isolated ARC fixture runtime."""
from __future__ import annotations
import argparse
import json
import os
import tempfile
from pathlib import Path
import queue
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from .portfolio_api import new_token, read_token
from .portfolio_client import Client, chat
from .portfolio_graph import CATALOG
from .portfolio_desktop_context import current_selection, approval_review, objective_projection, receipt_projection, runtime_health, checked_fixture_action
from . import attribution
from .procenv import child_env


def default_state_directory():
    if sys.platform=='win32':
        base=Path(os.environ.get('LOCALAPPDATA') or Path.home()/'AppData'/'Local')
    elif sys.platform=='darwin':
        base=Path.home()/'Library'/'Application Support'
    else:
        base=Path(os.environ.get('XDG_STATE_HOME') or Path.home()/'.local'/'state')
    directory=base/'ARC'
    directory.mkdir(parents=True,mode=0o700,exist_ok=True)
    return directory


def launch_local(directory, port=8769):
    root=Path(directory)/'arc-demo'; root.mkdir(mode=0o700,exist_ok=True)
    if root.is_symlink() or (os.name=='posix' and (root.stat().st_uid!=os.getuid() or root.stat().st_mode & 0o077)):
        raise ValueError('choose a private directory for demo state')
    files=[root/'client.token',root/'operator.token']
    if not any(p.exists() for p in files):
        for p in files: new_token(p)
    tokens=[read_token(p) for p in files]
    client=Client(f'http://127.0.0.1:{port}',tokens[1])
    try:
        health=client.health()
        if health['profile']!='fixture-only' or health['role']!='operator' or health['worker']!='running': raise ValueError('unexpected or unhealthy server')
        return client
    except (OSError,ValueError):
        with socket.socket() as probe:
            probe.settimeout(.5)
            if probe.connect_ex(('127.0.0.1',port))==0: raise ValueError('port in use by another server or credential mismatch')
    prefix=[sys.executable,'--fixture-worker'] if getattr(sys,'frozen',False) else [sys.executable,'-m','arc_cli.portfolio_api']
    args=prefix+['serve','--db',str(root/'demo.sqlite3'),'--client-token-file',str(files[0]),'--operator-token-file',str(files[1]),'--port',str(port)]
    options={'creationflags':subprocess.DETACHED_PROCESS|subprocess.CREATE_NEW_PROCESS_GROUP} if os.name=='nt' else {'start_new_session':True}
    env=child_env(('PYTHONPATH',),arc_config=True,inject={'PYINSTALLER_RESET_ENVIRONMENT':'1'} if getattr(sys,'frozen',False) else None)
    with (root/'worker.log').open('ab') as log:
        process=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=log,stderr=log,env=env,**options)
    client.process=process
    for _ in range(150):
        if process.poll() is not None: raise ValueError('local runtime exited before readiness')
        try:
            health=client.health()
            if health['role']=='operator' and health['worker']=='running': return client
        except (ValueError,OSError): pass
        time.sleep(.1)
    raise ValueError('runtime readiness timeout; inspect the local process before retrying')


class Desktop:
    def __init__(self,root):
        self.root=root; self.client=None; self.selected=None; self.current=None; self.ids=[]; self.busy=False; self.evidence_view=False
        self.role=None; self.worker=None; self.mutation_blocked=False
        self.results=queue.Queue(); root.title('ARC Desktop — fixture preview'); root.geometry('1060x700'); root.minsize(820,540)
        top=ttk.Frame(root,padding=12); top.pack(fill='x')
        ttk.Label(top,text='ARC',font=('TkDefaultFont',20,'bold')).pack(side='left')
        self.status=tk.StringVar(value='Disconnected · fixture preview')
        ttk.Label(top,textvariable=self.status).pack(side='left',padx=20)
        for title,action in [('Start local demo',self.local),('Connect',self.remote),('Stop fixture runtime',self.stop)]: ttk.Button(top,text=title,command=action).pack(side='right',padx=3)
        # Explore is a separate simulated window, without access to the runtime client.
        ttk.Button(top,text='Explore ARC',command=self.explore).pack(side='right',padx=12)
        # CPAL-1.0 section 14 / Exhibit B: attribution is shown from launch and stays visible.
        credit=ttk.Frame(root,padding=(12,0,12,8)); credit.pack(side='bottom',fill='x')
        ttk.Label(credit,text=attribution.PHRASE,font=('TkDefaultFont',11,'bold')).pack(side='left')
        ttk.Label(credit,text=f'{attribution.COPYRIGHT} · {attribution.URL} · {attribution.LICENSE_ID}').pack(side='left',padx=10)
        body=ttk.Panedwindow(root,orient='horizontal'); body.pack(fill='both',expand=True,padx=12,pady=(0,12))
        left=ttk.Frame(body,padding=8); center=ttk.Frame(body,padding=8); right=ttk.Frame(body,padding=8)
        body.add(left,weight=1); body.add(center,weight=3); body.add(right,weight=2)
        ttk.Label(left,text='Objectives').pack(anchor='w'); self.listbox=tk.Listbox(left,width=25,exportselection=False); self.listbox.pack(fill='both',expand=True); self.listbox.bind('<<ListboxSelect>>',self.choose)
        ttk.Button(left,text='Refresh',command=self.refresh).pack(fill='x')
        ttk.Label(center,text='What would you like to accomplish?',font=('TkDefaultFont',13,'bold')).pack(anchor='w')
        self.conversation=tk.Text(center,wrap='word',height=14,state='disabled'); self.conversation.pack(fill='both',expand=True,pady=8)
        self.demo=tk.StringVar(value='workspace'); ttk.Combobox(center,textvariable=self.demo,values=list(CATALOG),state='readonly').pack(fill='x')
        ttk.Button(center,text='Create fixture objective',command=self.submit).pack(fill='x',pady=4)
        models=ttk.Frame(center); models.pack(fill='x',pady=4)
        self.provider=tk.StringVar(value='ollama'); ttk.Combobox(models,textvariable=self.provider,values=['ollama'],width=9,state='readonly').pack(side='left')
        self.model=ttk.Entry(models); self.model.pack(side='left',fill='x',expand=True); self.model.insert(0,'')
        self.prompt=ttk.Entry(center); self.prompt.pack(fill='x'); ttk.Button(center,text='Send chat message (no tools)',command=self.send_chat).pack(fill='x',pady=4)
        ttk.Label(right,text='Graph / evidence').pack(anchor='w')
        self.graph_view=ttk.Treeview(right,columns=('stage','dependency','state'),show='headings',height=7)
        for column,label,width in [('stage','Stage',90),('dependency','Depends on',90),('state','State',155)]:
            self.graph_view.heading(column,text=label); self.graph_view.column(column,width=width,minwidth=55)
        self.graph_view.pack(fill='x',pady=4)
        self.details=tk.Text(right,wrap='word',width=32,state='disabled'); self.details.pack(fill='both',expand=True)
        ttk.Button(right,text='Approve exact plan',command=self.approve).pack(fill='x'); ttk.Button(right,text='Cancel objective',command=self.cancel).pack(fill='x'); ttk.Button(right,text='Inspect receipts',command=self.evidence).pack(fill='x')
        self.root.after(100,self.drain); self.root.after(1500,self.poll)
    def explore(self):
        from .portfolio_explore import open_window
        open_window(self.root)
    def write(self,widget,text,append=False):
        widget.configure(state='normal');
        if not append: widget.delete('1.0','end')
        widget.insert('end',text+'\n'); widget.see('end'); widget.configure(state='disabled')
    def clear_graph(self):
        for item in self.graph_view.get_children():self.graph_view.delete(item)
    def show_graph(self,record):
        self.clear_graph()
        try: projection=objective_projection(record)
        except ValueError as exc:
            self.write(self.details,str(exc)); return False
        for row in projection['rows']:self.graph_view.insert('','end',values=row)
        return True
    def run(self,fn,callback,*,runtime=False,mutation=False):
        if self.busy:return
        self.busy=True
        def task():
            try:self.results.put((callback,fn(),None,runtime,mutation))
            except Exception:self.results.put((callback,None,True,runtime,mutation))
        threading.Thread(target=task,daemon=True).start()
    def invalidate_runtime(self):
        self.role=None; self.worker=None; self.current=None; self.evidence_view=False
        self.clear_graph(); self.write(self.details,'Runtime state unavailable; refresh required.')
        self.status.set('Unavailable · fixture state not current')
    def can_mutate(self,operator=False):
        if self.busy or not self.client:return False
        if self.mutation_blocked:
            self.write(self.conversation,'Previous command outcome uncertain. Review runtime records before reconnecting.',True)
            return False
        if self.worker!='running' or self.role not in ('client','operator') or (operator and self.role!='operator'):
            self.write(self.conversation,'Current runtime health or authority does not permit this command.',True)
            return False
        return True
    def drain(self):
        try:
            while True:
                callback,value,error,runtime,mutation=self.results.get_nowait(); self.busy=False
                if error:
                    if runtime:self.invalidate_runtime()
                    if mutation:
                        self.mutation_blocked=True
                        self.write(self.conversation,'Command not confirmed. Inspect runtime records; no automatic retry.',True)
                    else:self.write(self.conversation,'Request unavailable. No successful result was confirmed.',True)
                else: callback(value)
        except queue.Empty:pass
        self.root.after(100,self.drain)
    def poll(self):
        if self.client and not self.busy:self.refresh()
        self.root.after(1500,self.poll)
    def connected(self,client):
        self.client=client; self.selected=None; self.current=None; self.evidence_view=False
        self.role=None; self.worker=None; self.mutation_blocked=False
        self.ids=[]; self.listbox.delete(0,'end'); self.clear_graph(); self.write(self.details,'Select an objective.')
        self.status.set('Checking fixture runtime…'); self.refresh()
    def local(self):
        if self.busy:return
        if self.mutation_blocked and not messagebox.askyesno('Unconfirmed command',
            'Have you reviewed the previous command outcome? Reconnecting clears the local command hold.'):
            return
        self.run(lambda:launch_local(default_state_directory()),self.connected)
    def remote(self):
        if self.busy:return
        if self.mutation_blocked and not messagebox.askyesno('Unconfirmed command',
            'Have you reviewed the previous command outcome? Reconnecting clears the local command hold.'):
            return
        url=simpledialog.askstring('Connect','HTTPS remote origin or loopback HTTP origin')
        if not url:return
        token=simpledialog.askstring('Credential','ARC fixture credential',show='*')
        if not token:return
        def connect():
            c=Client(url,token)
            runtime_health(c.health())
            return c
        self.run(connect,self.connected)
    def refresh(self):
        if not self.client:return
        client=self.client; selected=self.selected
        def collect():
            role,worker=runtime_health(client.health())
            rows=client.runs(); return role,worker,rows,client.show(selected) if selected and any(r['id']==selected for r in rows) else None
        def update(pair):
            if self.client is not client:return
            self.role,self.worker,rows,current=pair
            self.status.set('Fixture · '+self.role+' · worker '+self.worker+(' · command hold' if self.mutation_blocked else ''))
            self.ids=[r['id'] for r in rows]; self.listbox.delete(0,'end')
            for r in rows:self.listbox.insert('end',r['name']+' · '+r['status'])
            if self.selected in self.ids:self.listbox.selection_set(self.ids.index(self.selected))
            if self.selected!=selected:return
            self.current=current_selection(client,self.client,selected,self.selected,current)
            if self.current and not self.evidence_view:
                if self.show_graph(self.current):
                    self.write(self.details,json.dumps({k:self.current[k] for k in ('status','cursor','plan_hash','plan','output')},indent=2))
                else:self.current=None
            elif not self.current:
                self.clear_graph(); self.evidence_view=False
                self.write(self.details,'Objective unavailable; no current plan is authorized.')
        self.run(collect,update,runtime=True)
    def choose(self,_event):
        selection=self.listbox.curselection()
        if selection and selection[0]<len(self.ids):
            selected=self.ids[selection[0]]
            if selected==self.selected:return
            self.selected=selected; self.current=None; self.evidence_view=False
            self.clear_graph(); self.write(self.details,'Loading selected objective…'); self.refresh()
    def submit(self):
        if not self.can_mutate():return
        name=self.demo.get()
        def created(result):
            if self.client is not client:return
            self.selected=result['run']; self.current=None; self.evidence_view=False; self.clear_graph()
            self.write(self.details,'Loading selected objective…')
            self.write(self.conversation,'Objective created: '+CATALOG[name][0]+'\nExecution waits for operator approval.',True); self.refresh()
        client=self.client
        self.run(lambda:checked_fixture_action(client,'submit',name=name),created,runtime=True,mutation=True)
    def approve(self):
        if not self.can_mutate(operator=True):return
        client=self.client; selected=self.selected
        r=current_selection(client,self.client,selected,self.selected,self.current)
        try: review=approval_review(r)
        except ValueError as exc:
            self.write(self.conversation,str(exc),True); return
        if messagebox.askyesno('Approve exact fixture plan',review['display']):
            if self.client is not client or self.selected!=selected or self.current is not r or self.busy:return
            self.run(lambda:checked_fixture_action(client,'approve',run=review['run'],plan_hash=review['plan_hash']),
                     lambda _:self.refresh(),runtime=True,mutation=True)
    def cancel(self):
        if not self.can_mutate(operator=True) or not self.selected:return
        client=self.client; run=self.selected
        if messagebox.askyesno('Cancel objective','Cancel this fixture objective?\nObjective: '+run):
            if self.client is not client or self.selected!=run or self.busy:return
            self.run(lambda:checked_fixture_action(client,'cancel',run=run),lambda _:self.refresh(),
                     runtime=True,mutation=True)
    def evidence(self):
        if self.selected and self.client and not self.busy:
            run=self.selected; client=self.client
            def display(rows):
                if self.client is not client or self.selected!=run:return
                self.clear_graph()
                try: receipts=receipt_projection(run,rows)
                except ValueError as exc:
                    self.evidence_view=False; self.write(self.details,str(exc)); return
                self.evidence_view=True
                self.write(self.details,'Fixture receipt chain checked locally. This is not independent outcome verification.\n'
                           +str(len(receipts))+' receipts\n'+json.dumps(rows,indent=2))
            self.run(lambda:client.evidence(run),display,runtime=True)
    def stop(self):
        if not self.can_mutate(operator=True):return
        client=self.client
        if messagebox.askyesno('Stop runtime','Stop this fixture runtime at '+client.url+'? Queued work will wait until restarted.'):
            if self.client is not client or self.busy:return
            def stopped(_):
                if self.client is not client:return
                self.client=None; self.selected=None; self.current=None; self.evidence_view=False
                self.ids=[]; self.listbox.delete(0,'end'); self.clear_graph(); self.write(self.details,'Runtime disconnected.')
                self.status.set('Disconnected · runtime stopped')
            self.run(lambda:checked_fixture_action(client,'shutdown'),stopped,runtime=True,mutation=True)
    def send_chat(self):
        if self.busy:return
        prompt=self.prompt.get(); model=self.model.get(); provider=self.provider.get()
        if provider!='ollama':
            self.write(self.conversation,'Direct paid API chat is disabled in this desktop candidate; use an authorized local model.',True); return
        if not prompt or not model:return
        self.write(self.conversation,'You: '+prompt,True); self.prompt.delete(0,'end')
        self.run(lambda:chat(provider,model,prompt),lambda answer:self.write(self.conversation,'Model: '+str(answer),True))


def self_test(report):
    """Exercise a real window and a separate persistent worker, then reconnect."""
    root=tk.Tk(); Desktop(root); root.update_idletasks(); root.update()
    result={'profile':'fixture-only','window_created':True,'verified':False}
    with tempfile.TemporaryDirectory(prefix='arc-desktop-smoke-') as temp:
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0)); port=probe.getsockname()[1]
        client=None; process=None
        def wait(run,status):
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                state=client.show(run)
                if state['status']==status:return state
                if state['status'] in ('failed','cancelled'):raise RuntimeError('run failed')
                if client.health()['worker']!='running':raise RuntimeError('worker stopped')
                time.sleep(.1)
            raise RuntimeError('objective checkpoint timeout')
        try:
            client=launch_local(temp,port); process=client.process
            run=client.submit('continuity')['run']; state=wait(run,'awaiting_approval')
            client.approve(run,state['plan_hash'])
            root.destroy(); result['window_closed']=True
            time.sleep(1.5)
            client=Client(f'http://127.0.0.1:{port}',read_token(Path(temp)/'arc-demo'/'operator.token'))
            wait(run,'verified')
            result['verified']=sum(e['node']=='execute' for e in client.evidence(run))==1
            if not result['verified']:raise RuntimeError('duplicate or missing execution')
        finally:
            if client and process:
                client.call('/v1/shutdown',{})
                process.wait(timeout=15)
    Path(report).write_text(json.dumps(result),encoding='utf-8')
    return 0


def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    if args and args[0]=='--fixture-worker':
        from .portfolio_api import main as worker_main
        return worker_main(args[1:])
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test',type=Path,help='write a local packaged-app smoke-test report')
    parsed=parser.parse_args(args)
    if parsed.self_test:return self_test(parsed.self_test)
    root=tk.Tk(); Desktop(root); root.mainloop(); return 0


if __name__=='__main__':raise SystemExit(main())
