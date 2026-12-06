"""Build and smoke-test the fixture edition on the current graphical OS."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
DIST=ROOT/'dist'
NAME='ARC-Desktop'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--smoke',action='store_true')
    a=parser.parse_args()
    subprocess.run([sys.executable,'-m','PyInstaller','--noconfirm','--clean','--onedir','--windowed','--name',NAME,'--distpath',str(DIST),str(ROOT/'desktop_entry.py')],cwd=ROOT,check=True)
    bundle=DIST/(NAME+'.app' if sys.platform=='darwin' else NAME)
    exe=bundle/('Contents/MacOS/'+NAME if sys.platform=='darwin' else NAME+('.exe' if sys.platform=='win32' else ''))
    if not exe.is_file():raise RuntimeError('expected native launcher missing')
    if a.smoke:
        with tempfile.TemporaryDirectory() as temp:
            report=Path(temp)/'report.json'
            subprocess.run([str(exe),'--self-test',str(report)],timeout=120,check=True)
            result=json.loads(report.read_text(encoding='utf-8'))
            if not all(result.get(k) is True for k in ('window_created','window_closed','verified')):
                raise RuntimeError('desktop smoke test failed')
            print(json.dumps(result))
    stem=DIST/f'{NAME}-{sys.platform}-{platform.machine()}'
    if sys.platform=='darwin':
        archive=str(stem)+'.zip'
        subprocess.run(['ditto','-c','-k','--sequesterRsrc','--keepParent',str(bundle),archive],check=True)
    else:
        archive=shutil.make_archive(str(stem),'zip' if sys.platform=='win32' else 'gztar',root_dir=bundle.parent,base_dir=bundle.name)
    print(archive)
    return 0


if __name__=='__main__':raise SystemExit(main())
