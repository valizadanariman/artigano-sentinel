"""Build one portable desktop launcher on the current OS/architecture."""
import pathlib,platform,subprocess,sys,os,shutil,zipfile,tarfile,importlib.metadata
ROOT=pathlib.Path(__file__).resolve().parents[1]
os.chdir(ROOT)
name='ArtiganoSentinel'; version='1.0.1'; osname={'Windows':'windows','Darwin':'macos','Linux':'linux'}[platform.system()]; arch={'AMD64':'x64','x86_64':'x64','aarch64':'arm64','arm64':'arm64','ARM64':'arm64'}[platform.machine()]; stem=f'{name}-{version}-{osname}-{arch}'
cmd=[sys.executable,'-m','PyInstaller','--noconfirm','--clean','--onefile','--name',name,'--add-data',f'sentinel/web{os.pathsep}sentinel/web','--add-data',f'samples{os.pathsep}samples','--collect-all','yaml','--collect-all','webview']
if osname=='windows': cmd+=['--windowed','--icon','assets/icon.ico']
if osname=='macos': cmd+=['--windowed','--icon','assets/icon.icns']
cmd+=['launcher.py']; subprocess.run(cmd,check=True)
bundle=ROOT/'dist'/(name+'.app') if osname=='macos' else None
binary=(bundle/'Contents'/'MacOS'/name) if bundle else ROOT/'dist'/(name+('.exe' if osname=='windows' else ''))
out=ROOT/'release'; out.mkdir(exist_ok=True)
# Collect installed distribution notices and Python runtime license where available.
notice=ROOT/'build'/'release-notices'; notice.mkdir(parents=True,exist_ok=True)
for n in ('LICENSE','THIRD_PARTY.md'): shutil.copy2(ROOT/n,notice/n)
for distname in ('PyYAML','pywebview','bottle','proxy-tools','pythonnet','pyobjc-core','pyobjc-framework-Cocoa','pyobjc-framework-Quartz','pyobjc-framework-WebKit','pyobjc-framework-Security','pyobjc-framework-UniformTypeIdentifiers','PyGObject','PyGObject-stubs','pycairo','pyinstaller','altgraph','packaging','pyinstaller-hooks-contrib','pefile','pywin32-ctypes','macholib'):
    try: dist=importlib.metadata.distribution(distname)
    except importlib.metadata.PackageNotFoundError: continue
    for f in dist.files or []:
        if 'dist-info' in str(f) and any(x in f.name.lower() for x in ('license','copying','notice')):
            src=dist.locate_file(f)
            if src.is_file(): shutil.copy2(src,notice/(distname+'-'+f.name))
for path in (pathlib.Path(sys.base_prefix)/'LICENSE.txt',pathlib.Path(sys.base_prefix)/'LICENSE',pathlib.Path(sys.base_prefix)/'lib'/f'python{sys.version_info.major}.{sys.version_info.minor}'/'LICENSE.txt'):
    if path.is_file(): shutil.copy2(path,notice/'Python-LICENSE.txt'); break
with zipfile.ZipFile(out/(stem+'-notices.zip'),'w',zipfile.ZIP_DEFLATED) as z:
    for f in notice.iterdir(): z.write(f,f.name)
if osname=='windows': shutil.copy2(binary,out/(stem+'.exe'))
elif osname=='linux':
    files=[(binary,name),(ROOT/'LICENSE','LICENSE'),(ROOT/'docs'/'QUICKSTART.md','QUICKSTART.md')]
    with tarfile.open(out/(stem+'.tar.gz'),'w:gz') as t:
        for p,n in files:t.add(p,arcname=n)
else:
    archive=out/(stem+'.zip')
    subprocess.run(['ditto','-c','-k','--sequesterRsrc','--keepParent',str(bundle),str(archive)],check=True)
    with zipfile.ZipFile(archive,'a',zipfile.ZIP_DEFLATED) as z:
        z.write(ROOT/'LICENSE','LICENSE')
        z.write(ROOT/'docs'/'QUICKSTART.md','QUICKSTART.md')
print('Built',stem)
