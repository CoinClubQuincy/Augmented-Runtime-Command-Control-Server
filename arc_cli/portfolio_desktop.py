"""Lightweight native desktop prototype for the isolated ARC fixture runtime."""
from __future__ import annotations
import json
import os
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


def launch_local(directory):
    root=Path(directory)/'arc-demo'; root.mkdir(mode=0o700,exist_ok=True)
    if root.is_symlink() or (os.name=='posix' and (root.stat().st_uid!=os.getuid() or root.stat().st_mode & 0o077)):
        raise ValueError('choose a private directory for demo state')
    files=[root/'client.token',root/'operator.token']
    if not any(p.exists() for p in files):
        for p in files: new_token(p)
    tokens=[read_token(p) for p in files]
    client=Client('http://127.0.0.1:8769',tokens[1])
    try:
        health=client.health()
        if health['profile']!='fixture-only' or health['role']!='operator': raise ValueError('unexpected server')
        return client
    except (OSError,ValueError):
        with socket.socket() as probe:
            probe.settimeout(.5)
            if probe.connect_ex(('127.0.0.1',8769))==0: raise ValueError('port in use by another server or credential mismatch')
    args=[sys.executable,'-m','arc_cli.portfolio_api','serve','--db',str(root/'demo.sqlite3'),'--client-token-file',str(files[0]),'--operator-token-file',str(files[1])]
    options={'creationflags':subprocess.DETACHED_PROCESS|subprocess.CREATE_NEW_PROCESS_GROUP} if os.name=='nt' else {'start_new_session':True}
    process=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**options)
    for _ in range(50):
        if process.poll() is not None: raise ValueError('local runtime exited before readiness')
        try:
            if client.health()['role']=='operator': return client
        except (ValueError,OSError): pass
        time.sleep(.1)
    raise ValueError('runtime readiness timeout; inspect the local process before retrying')


class Desktop:
    def __init__(self,root):
        self.root=root; self.client=None; self.selected=None; self.current=None; self.ids=[]; self.busy=False; self.evidence_view=False
        self.results=queue.Queue(); root.title('ARC Desktop — fixture preview'); root.geometry('1060x700'); root.minsize(820,540)
        top=ttk.Frame(root,padding=12); top.pack(fill='x')
        ttk.Label(top,text='ARC',font=('TkDefaultFont',20,'bold')).pack(side='left')
        self.status=tk.StringVar(value='Disconnected · fixture preview')
        ttk.Label(top,textvariable=self.status).pack(side='left',padx=20)
        for title,action in [('Start local demo',self.local),('Connect',self.remote),('Stop fixture runtime',self.stop)]: ttk.Button(top,text=title,command=action).pack(side='right',padx=3)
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
        self.provider=tk.StringVar(value='ollama'); ttk.Combobox(models,textvariable=self.provider,values=['ollama','openai'],width=9,state='readonly').pack(side='left')
        self.model=ttk.Entry(models); self.model.pack(side='left',fill='x',expand=True); self.model.insert(0,'')
        self.prompt=ttk.Entry(center); self.prompt.pack(fill='x'); ttk.Button(center,text='Send chat message (no tools)',command=self.send_chat).pack(fill='x',pady=4)
        ttk.Label(right,text='Graph / evidence').pack(anchor='w'); self.details=tk.Text(right,wrap='word',width=32,state='disabled'); self.details.pack(fill='both',expand=True)
        ttk.Button(right,text='Approve exact plan',command=self.approve).pack(fill='x'); ttk.Button(right,text='Cancel objective',command=self.cancel).pack(fill='x'); ttk.Button(right,text='Inspect receipts',command=self.evidence).pack(fill='x')
        self.root.after(100,self.drain); self.root.after(1500,self.poll)
    def write(self,widget,text,append=False):
        widget.configure(state='normal');
        if not append: widget.delete('1.0','end')
        widget.insert('end',text+'\n'); widget.see('end'); widget.configure(state='disabled')
    def run(self,fn,callback):
        if self.busy:return
        self.busy=True
        def task():
            try:self.results.put((callback,fn(),None))
            except Exception as e:self.results.put((callback,None,str(e)))
        threading.Thread(target=task,daemon=True).start()
    def drain(self):
        try:
            while True:
                callback,value,error=self.results.get_nowait(); self.busy=False
                if error: self.write(self.conversation,'Error: '+error,True)
                else: callback(value)
        except queue.Empty:pass
        self.root.after(100,self.drain)
    def poll(self):
        if self.client and not self.busy:self.refresh()
        self.root.after(1500,self.poll)
    def connected(self,client):
        self.client=client; self.selected=None; self.current=None; self.evidence_view=False; self.status.set('Connected · fixture only'); self.refresh()
    def local(self):
        directory=filedialog.askdirectory(title='Choose a directory for isolated demo state')
        if directory:self.run(lambda:launch_local(directory),self.connected)
    def remote(self):
        url=simpledialog.askstring('Connect','HTTPS remote origin or loopback HTTP origin')
        if not url:return
        token=simpledialog.askstring('Credential','ARC fixture credential',show='*')
        if not token:return
        def connect():
            c=Client(url,token)
            if c.health()['profile']!='fixture-only':raise ValueError('not a fixture gateway')
            return c
        self.run(connect,self.connected)
    def refresh(self):
        if not self.client:return
        selected=self.selected
        def collect():
            rows=self.client.runs(); return rows,self.client.show(selected) if selected and any(r['id']==selected for r in rows) else None
        def update(pair):
            rows,current=pair; self.ids=[r['id'] for r in rows]; self.listbox.delete(0,'end')
            for r in rows:self.listbox.insert('end',r['name']+' · '+r['status'])
            if selected in self.ids:self.listbox.selection_set(self.ids.index(selected))
            self.current=current
            if current and not self.evidence_view:self.write(self.details,json.dumps({k:current[k] for k in ('status','cursor','plan_hash','plan','output')},indent=2))
        self.run(collect,update)
    def choose(self,_event):
        selection=self.listbox.curselection()
        if selection:self.selected=self.ids[selection[0]]; self.evidence_view=False; self.refresh()
    def submit(self):
        if not self.client:return
        name=self.demo.get()
        def created(result):
            self.selected=result['run']; self.evidence_view=False; self.write(self.conversation,'Objective created: '+CATALOG[name][0]+'\nExecution waits for operator approval.',True); self.refresh()
        self.run(lambda:self.client.submit(name),created)
    def approve(self):
        r=self.current
        if not r or r['status']!='awaiting_approval':return
        if messagebox.askyesno('Approve exact fixture plan',r['plan']['objective']+'\nFixture only\nPlan: '+r['plan_hash']+'\nAuthorize this exact plan?'):
            self.run(lambda:self.client.approve(r['id'],r['plan_hash']),lambda _:self.refresh())
    def cancel(self):
        if self.selected and messagebox.askyesno('Cancel objective','Cancel this fixture objective?'):
            run=self.selected; self.run(lambda:self.client.cancel(run),lambda _:self.refresh())
    def evidence(self):
        if self.selected:
            run=self.selected
            def display(rows):
                self.evidence_view=True; self.write(self.details,json.dumps(rows,indent=2))
            self.run(lambda:self.client.evidence(run),display)
    def stop(self):
        if self.client and messagebox.askyesno('Stop runtime','Stop this fixture runtime? Queued work will wait until restarted.'):
            def stopped(_):self.client=None; self.status.set('Disconnected · runtime stopped')
            self.run(lambda:self.client.call('/v1/shutdown',{}),stopped)
    def send_chat(self):
        prompt=self.prompt.get(); model=self.model.get(); provider=self.provider.get(); key=None
        if provider=='openai':
            if not messagebox.askyesno('External processing','Send only this message to OpenAI API? No ARC state or tools are included. API usage may incur charges.'):return
            key=simpledialog.askstring('OpenAI API credential','API key (not stored)',show='*')
            if not key:return
        if not prompt or not model:return
        self.write(self.conversation,'You: '+prompt,True); self.prompt.delete(0,'end')
        self.run(lambda:chat(provider,model,prompt,key),lambda answer:self.write(self.conversation,'Model: '+str(answer),True))


def main():
    root=tk.Tk(); Desktop(root); root.mainloop()


if __name__=='__main__':main()
