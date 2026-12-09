import argparse, json, os, secrets, sys, webbrowser, threading, html, sqlite3, urllib.request, subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from .engine import Store, parse, MAX_BYTES, LEVELS
from .rules import BUILTINS, TECHNIQUES

ROOT=Path(__file__).resolve().parent
WEB=ROOT/'web'
SAMPLES=ROOT.parent/'samples'
def data_path():
    if sys.platform=='win32': base=Path(os.environ.get('LOCALAPPDATA',Path.home()/'AppData/Local'))
    elif sys.platform=='darwin': base=Path.home()/'Library/Application Support'
    else: base=Path(os.environ.get('XDG_DATA_HOME',Path.home()/'.local/share'))
    return base/'Artigano'/'Sentinel'/'workspace.sqlite3'

def rule_text(text):
    if len(text)>64000: raise ValueError('Rule exceeds 64 KB')
    try: return json.loads(text)
    except json.JSONDecodeError:
        try: import yaml
        except ImportError: raise ValueError('Install PyYAML for YAML import, or use JSON')
        # No aliases or anchors: avoid recursive and expansion-heavy YAML documents.
        if any(isinstance(t,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken)) for t in yaml.scan(text)): raise ValueError('YAML anchors and aliases are disabled')
        return yaml.safe_load(text)

def make_server(store,port=0):
    token=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def send(self,code,body,ctype='application/json; charset=utf-8'):
            if not isinstance(body,bytes): body=json.dumps(body,ensure_ascii=False).encode()
            self.send_response(code); self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(len(body))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"); self.end_headers(); self.wfile.write(body)
        def valid(self,api=False):
            expected=f'127.0.0.1:{self.server.server_port}'
            if self.headers.get('Host')!=expected or self.headers.get('Origin') not in (None,'http://'+expected): self.send(403,{'error':'Invalid local origin'}); return False
            if api and not secrets.compare_digest(self.headers.get('X-Sentinel-Token',''),token): self.send(403,{'error':'Invalid session token'}); return False
            return True
        def do_GET(self):
            u=urlsplit(self.path); p=u.path
            if not self.valid(p.startswith('/api/')): return
            if p in ('/','/app.js','/style.css','/readability.css','/icon.svg'):
                file={'/':'index.html','/app.js':'app.js','/style.css':'style.css','/readability.css':'readability.css','/icon.svg':'icon.svg'}[p]; body=(WEB/file).read_bytes()
                if p=='/': body=body.replace(b'__SESSION_TOKEN__',token.encode())
                return self.send(200,body,{'/':'text/html; charset=utf-8','/app.js':'application/javascript; charset=utf-8','/style.css':'text/css; charset=utf-8','/readability.css':'text/css; charset=utf-8','/icon.svg':'image/svg+xml'}[p])
            q=parse_qs(u.query); get=lambda k,d='':q.get(k,[d])[0]
            try:
                with store.lock:
                    off=max(0,int(get('offset','0'))); lim=min(200,max(1,int(get('limit','100'))))
                    if p=='/api/summary': data=store.summary(); data['technique_names']=TECHNIQUES
                    elif p=='/api/events': data=store.events(get('q'),get('source'),off,lim)
                    elif p.startswith('/api/event/'): data=store.event(int(p.rsplit('/',1)[1]))
                    elif p=='/api/alerts': data=store.alerts(get('status'),get('severity'),off,lim)
                    elif p=='/api/rules': data=store.rules()
                    elif p=='/api/incidents': data=store.incidents()
                    elif p=='/api/report': data=store.report()
                    else: return self.send(404,{'error':'Not found'})
                self.send(200,data)
            except (ValueError,TypeError) as e: self.send(400,{'error':str(e)})
            except Exception: self.send(500,{'error':'Local workspace error'})
        def do_POST(self):
            if not self.valid(True): return
            if self.headers.get('Content-Type','').split(';')[0]!='application/json': return self.send(415,{'error':'JSON required'})
            try:
                n=int(self.headers.get('Content-Length','0'))
                if n<1 or n>MAX_BYTES*2+65536: raise ValueError('Request size limit exceeded')
                d=json.loads(self.rfile.read(n)); p=urlsplit(self.path).path
                if not isinstance(d,dict): raise ValueError('JSON object required')
                if p=='/api/import': out=store.ingest(*parse(d['text'],d.get('format','auto'),d.get('source','auto')))
                elif p=='/api/demo':
                    rows=[]; bad=[]
                    for f,fmt,src in [('windows.json','json','windows'),('syslog.log','syslog','syslog'),('suricata.jsonl','json','suricata'),('zeek.log','zeek','zeek')]:
                        r,b=parse((SAMPLES/f).read_text(),fmt,src); rows+=r; bad+=b
                    out=store.ingest(rows,bad)
                elif p=='/api/rules': store.add_rule(rule_text(d['text'])); out={'ok':True}
                elif p=='/api/rule-toggle':
                    if type(d['enabled']) is not bool: raise ValueError('Boolean required')
                    store.toggle(d['id'],d['enabled']); out={'ok':True}
                elif p=='/api/rescan': out={'alerts':store.rescan()}
                elif p=='/api/alert-update': store.alert_update(int(d['id']),d['status'],d.get('note','')); out={'ok':True}
                elif p=='/api/incidents': out={'id':store.incident(d['title'],d['severity'],d.get('note',''),d.get('alert_ids',[]))}
                elif p=='/api/incident-update': store.incident_update(int(d['id']),d['status'],d.get('note','')); out={'ok':True}
                elif p=='/api/reset':
                    if d.get('confirm')!='RESET': raise ValueError('Confirmation required')
                    store.reset(); out={'ok':True}
                elif p=='/api/shutdown':
                    self.send(200,{'ok':True}); threading.Thread(target=self.server.shutdown,daemon=True).start(); return
                else: return self.send(404,{'error':'Not found'})
                self.send(200,out)
            except (ValueError,TypeError,KeyError,RecursionError,sqlite3.IntegrityError) as e: self.send(400,{'error':str(e)[:300]})
            except Exception as e:
                if e.__class__.__module__.startswith(('yaml','xml.etree')): self.send(400,{'error':'Malformed import or rule'})
                else: self.send(500,{'error':'Local workspace error'})
    srv=ThreadingHTTPServer(('127.0.0.1',port),Handler); srv.daemon_threads=True; return srv,token

def run_desktop(srv,url):
    try:
        import webview
    except ImportError as e:
        raise RuntimeError('The desktop window requires PyWebView. Install the project requirements.') from e
    webview.create_window('Artigano Sentinel',url,width=1280,height=850,min_size=(720,560))
    server_thread=threading.Thread(target=srv.serve_forever,daemon=True)
    server_thread.start()
    try:
        with urllib.request.urlopen(url,timeout=10) as response:
            if response.status!=200: raise RuntimeError(f'Local app server returned HTTP {response.status}')
        webview.start()
    finally:
        if server_thread.is_alive(): srv.shutdown()
        server_thread.join()

def main():
    a=argparse.ArgumentParser(description='Artigano Sentinel local SOC workspace')
    a.add_argument('--port',type=int,default=0)
    a.add_argument('--db',type=Path,default=None)
    ui=a.add_mutually_exclusive_group()
    ui.add_argument('--browser',action='store_true',help='Open the UI in the default browser')
    ui.add_argument('--no-browser',action='store_true',help='Run the local service without a UI')
    args=a.parse_args()
    path=args.db or data_path()
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if os.name!='nt' and not path.exists():
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
    store=Store(str(path),BUILTINS)
    srv,_=make_server(store,args.port)
    url=f'http://127.0.0.1:{srv.server_port}/'
    if sys.stdout is not None:
        print(f'Artigano Sentinel: {url}\nWorkspace: {path}\nClose the app window to stop the service.',flush=True)
    try:
        if args.browser:
            webbrowser.open(url)
            srv.serve_forever()
        elif args.no_browser:
            srv.serve_forever()
        else:
            try:
                run_desktop(srv,url)
            except Exception as e:
                if os.name=='nt':
                    import ctypes
                    ctypes.windll.user32.MessageBoxW(None,str(e),'Artigano Sentinel',0x10)
                elif sys.stderr is None and sys.platform=='darwin':
                    message=str(e).replace('\\','\\\\').replace('"','\\"')
                    script=f'display dialog "{message}" buttons {{"OK"}} default button "OK" with title "Artigano Sentinel" with icon stop'
                    subprocess.run(['osascript','-e',script],check=False)
                raise
    except KeyboardInterrupt: pass
    finally:
        srv.server_close()
        store.db.close()
