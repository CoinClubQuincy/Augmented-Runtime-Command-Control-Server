"""Bounded HTTP client for ARC fixture API; no redirects or plaintext remote tokens."""
from __future__ import annotations
import json
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


def endpoint(url):
    p=urlsplit(url)
    if p.username or p.password or p.query or p.fragment or p.path not in ('','/') or not p.hostname:
        raise ValueError('enter an HTTPS origin or local loopback origin')
    if p.scheme!='https' and not (p.scheme=='http' and p.hostname in ('127.0.0.1','localhost','::1')):
        raise ValueError('remote connection requires HTTPS')
    return url.rstrip('/')


def json_request(url, token, data=None, timeout=5):
    headers={'Accept':'application/json'}
    if token: headers['Authorization']='Bearer '+token
    payload=None
    if data is not None: payload=json.dumps(data).encode(); headers['Content-Type']='application/json'
    request=Request(url,data=payload,headers=headers)
    try:
        with build_opener(ProxyHandler({}),NoRedirect()).open(request,timeout=timeout) as response:
            raw=response.read(1_048_577)
            if len(raw)>1_048_576: raise ValueError('response limit exceeded')
            return json.loads(raw)
    except HTTPError as e: raise ValueError(f'HTTP {e.code}; request was not accepted') from None


class Client:
    def __init__(self,url,token): self.url=endpoint(url); self.token=token
    def call(self,path,data=None):
        if not path.startswith('/v1/') or '//' in path or '..' in path: raise ValueError('invalid API path')
        return json_request(self.url+path,self.token,data)
    def health(self): return self.call('/v1/health')
    def catalog(self): return self.call('/v1/catalog')
    def runs(self): return self.call('/v1/runs')
    def submit(self,name): return self.call('/v1/runs',{'name':name})
    def show(self,run): return self.call('/v1/runs/'+run)
    def evidence(self,run): return self.call('/v1/runs/'+run+'/evidence')
    def approve(self,run,plan_hash): return self.call('/v1/runs/'+run+'/approve',{'plan_hash':plan_hash})
    def cancel(self,run): return self.call('/v1/runs/'+run+'/cancel',{})


def chat(provider,model,prompt,key=None):
    """Explicit one-message chat. No tools, ARC state, keys or other context sent to model."""
    if not model or len(model)>200 or not prompt or len(prompt)>8000: raise ValueError('invalid model or prompt')
    messages=[{'role':'user','content':prompt}]
    if provider=='ollama':
        result=json_request('http://127.0.0.1:11434/api/chat',None,{'model':model,'messages':messages,'stream':False},timeout=60)
        return result['message']['content']
    if provider=='openai':
        if not key: raise ValueError('OpenAI API key required; ChatGPT subscription is separate')
        result=json_request('https://api.openai.com/v1/chat/completions',key,{'model':model,'messages':messages,'stream':False},timeout=60)
        return result['choices'][0]['message']['content']
    raise ValueError('unsupported provider')
