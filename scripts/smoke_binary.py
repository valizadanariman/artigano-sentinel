"""Verify the packaged launcher really serves the web assets and demo."""
import json,os,pathlib,subprocess,tempfile,time,urllib.request,re,socket,sys
with tempfile.TemporaryDirectory() as t:
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    if sys.platform=='darwin':
        path=pathlib.Path('dist')/'ArtiganoSentinel.app'/'Contents'/'MacOS'/'ArtiganoSentinel'
    else:
        path=pathlib.Path('dist')/('ArtiganoSentinel.exe' if os.name=='nt' else 'ArtiganoSentinel')
    p=subprocess.Popen([str(path.resolve()),'--no-browser','--db',str(pathlib.Path(t)/'test.db'),'--port',str(port)])
    url=f'http://127.0.0.1:{port}'; token=None
    try:
        for i in range(90):
            try:
                with urllib.request.urlopen(url,timeout=1) as r: page=r.read().decode()
                break
            except OSError: time.sleep(1)
        else: raise RuntimeError('Packaged server did not start')
        token=re.search(r'name="sentinel-session" content="([^"]+)"',page)[1]
        for asset in ('/style.css','/readability.css','/app.js','/icon.svg'):
            with urllib.request.urlopen(url+asset) as r: assert len(r.read())>100
        req=urllib.request.Request(url+'/api/demo',data=b'{}',headers={'Content-Type':'application/json','X-Sentinel-Token':token})
        with urllib.request.urlopen(req) as r: assert json.load(r)['imported']==216
        print('Packaged launcher smoke test passed')
    finally:
        if token and p.poll() is None:
            req=urllib.request.Request(url+'/api/shutdown',data=b'{}',headers={'Content-Type':'application/json','X-Sentinel-Token':token})
            with urllib.request.urlopen(req,timeout=5) as r: r.read()
        p.wait(timeout=15)
