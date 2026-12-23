"""Stage pinned Squid + reviewed connector into a NEW build workspace.

No installation, service change, network rule change, or runtime activation.
The generated build.sh builds artifacts only. Requires Python 3.11.8+.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import urllib.request

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace",required=True,type=Path)
    parser.add_argument("--cache",type=Path,help="Optional read-only directory with squid-7.8.tar.xz and json.hpp")
    args=parser.parse_args()
    base=Path(__file__).resolve().parent
    lock=json.loads((base/'upstream-lock.json').read_text(encoding='utf8'))
    pins={entry['component']:entry for entry in lock['components']}
    workspace=args.workspace.resolve()
    if workspace.exists():raise SystemExit('Workspace must be new; existing files are never overwritten')
    workspace.mkdir(parents=True)
    (workspace/'inputs').mkdir()
    inputs={}
    for component,name in [('squid','squid-7.8.tar.xz'),('connector-json','json.hpp')]:
        pin=pins[component];destination=workspace/'inputs'/name
        cached=args.cache/name if args.cache else None
        if cached and cached.is_file():
            if sha(cached)!=pin['sha256']:raise SystemExit('Cached input digest mismatch: '+component)
            shutil.copyfile(cached,destination)
        else:
            request=urllib.request.Request(pin['url'],headers={'User-Agent':'SENTINEL-reproducible-build'})
            with urllib.request.urlopen(request,timeout=30) as response,destination.open('xb') as output:
                count=0
                while chunk:=response.read(64*1024):
                    count+=len(chunk)
                    if count>8*1024*1024:raise SystemExit('Input exceeds pinned build download cap')
                    output.write(chunk)
        if sha(destination)!=pin['sha256']:raise SystemExit('Input digest mismatch: '+component)
        inputs[name]=pin['sha256']
    with tarfile.open(workspace/'inputs/squid-7.8.tar.xz') as archive:
        if sum(member.size for member in archive.getmembers())>32*1024*1024:raise SystemExit('Source extraction exceeds budget')
        archive.extractall(workspace,filter='data')
    source=workspace/'squid-7.8'
    patch=workspace/'patch'
    subprocess.run([sys.executable,str(base/'patches/patch_squid.py'),'--source',str(source),'--output',str(patch)],check=True)
    manifest=json.loads((patch/'patch-manifest.json').read_text())
    for name in manifest['files']:shutil.copyfile(patch/name,source/name)
    shutil.copytree(base/'sentinel',source/'src/sentinel')
    (source/'src/sentinel/.deps').mkdir()
    (workspace/'deps/nlohmann').mkdir(parents=True)
    shutil.copyfile(workspace/'inputs/json.hpp',workspace/'deps/nlohmann/json.hpp')
    # No make install. Caller may inspect and run this on Linux. Keep debug info
    # off in this development profile so a small VM can build within disk bounds.
    script='''#!/bin/sh
set -eu
build_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$build_root/squid-7.8"
export CFLAGS='-O0 -g0'
export CXXFLAGS='-O0 -g0'
./configure --prefix="$build_root/install" --with-openssl --without-gnutls \\
  --enable-ssl-crtd --enable-icap-client --enable-linux-netfilter \\
  --disable-auth --disable-external-acl-helpers --disable-url-rewrite-helpers \\
  --disable-storeid-rewrite-helpers --disable-strict-error-checking
make -j1 CPPFLAGS="-I'$build_root/deps'"
'''
    (workspace/'build.sh').write_text(script,encoding='utf8',newline='\n')
    if os.name!='nt':(workspace/'build.sh').chmod(0o700)
    manifest.update(inputs=inputs,connector_sources={p.name:sha(p) for p in (base/'sentinel').glob('*') if p.is_file()},
                    installed=False,capability='HTTP_TLS_CLIENTHELLO_AWAITING_RUNTIME_VERIFICATION',system_acceptance='NOT_RUN')
    (workspace/'build-inputs.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf8')
    print('Staged only. Build on Linux: sh '+shlex.quote(str(workspace/'build.sh')))

if __name__=='__main__':main()
