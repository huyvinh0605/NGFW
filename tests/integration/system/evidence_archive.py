"""Immutable, verified public evidence snapshots; never export product state.

Export runs only after the workload has stopped. Archive members are copied
from regular files with stable inode/size/mtime; restoration never uses tar's
path extraction. Earlier failed archives and copies remain on disk.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile
import time

PREFIXES = ('smoke-', 'readback-', 'origin-', 'permissions-', 'faults-',
            'roles-', 'recovery-', 'boot-', 'regression-', 'activation-',
            'upgrade-', 'matrix-', 'sampling-', 'tls-fixture-', 'transitions-', 'performance-', 'soak-')
EXTRAS = ('probe-m3', 'probe-m4', 'probe-m4-tproxy', 'privileged-network', 'm4-live')
PRIVATE = {'previous', 'binary-aliases', 'private-tools', 'private-sysctl',
           'state', '__pycache__'}
MANIFEST = 'archive-manifest.json'


def public_name(name):
    path = PurePosixPath(name)
    if (path.is_absolute() or not path.parts or str(path) != name
            or any(p in ('', '.', '..') or ':' in p or '\\' in p for p in path.parts)):
        return False
    if any(p in PRIVATE or p.startswith(('private-', 'candidate-private-')) for p in path.parts):
        return False
    if path.suffix.lower() in ('.key', '.env', '.vmdk', '.vmem', '.vmss'):
        return False
    return path.parts[0].startswith(PREFIXES) or (len(path.parts) == 1 and path.suffix == '.json') or path.parts[0] in EXTRAS


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def selected_roots(root, remote_root, include=None):
    if include is not None:
        if not include or len(include) != len(set(include)):
            raise ValueError('Nonempty unique artifact roots required')
        for name in include:
            if len(PurePosixPath(name).parts) != 1 or not public_name(name):
                raise ValueError('Unsafe artifact root: ' + name)
            if not (root / name).exists() or (root / name).is_symlink():
                raise ValueError('Missing or linked artifact root: ' + name)
        return [(root, include)]
    return [(root, [p.name for p in root.iterdir() if p.name.startswith(PREFIXES) or p.suffix == '.json']),
            (remote_root, list(EXTRAS))]


def export(remote_root, include=None):
    from native_lab import ROOT, require_clone
    import pwd
    require_clone()
    entries = []
    for directory, names in selected_roots(ROOT, remote_root, include):
        for name in sorted(names):
            source = directory / name
            if not source.exists():
                continue
            paths = [source, *sorted(source.rglob('*'))] if source.is_dir() else [source]
            for path in paths:
                if path.is_symlink():
                    raise RuntimeError('Refuse evidence symlink: ' + str(path))
                if path.is_dir():
                    continue
                relative = path.relative_to(directory).as_posix()
                if not public_name(relative) or not path.is_file():
                    raise RuntimeError('Nonpublic evidence member: ' + relative)
                entries.append((relative, path))
    if len({name for name, _ in entries}) != len(entries):
        raise RuntimeError('Duplicate export paths')
    planned_bytes = sum(path.stat().st_size for _, path in entries)
    usage = shutil.disk_usage(ROOT)
    if usage.free < max(usage.total * .20, planned_bytes * 2):
        raise RuntimeError('Insufficient storage headroom for evidence snapshot')
    # Outside public enumeration; the archive itself must not recursively enter
    # the next export. Only the resulting archive is granted to the lab user.
    output = ROOT / ('evidence-export-' + str(time.time_ns()))
    output.mkdir(mode=0o700)
    archive = output / 'public.tar.gz'
    records = []
    with tarfile.open(archive, 'w:gz', compresslevel=1) as tar:
        for name, path in entries:
            with path.open('rb') as stream:
                before = os.fstat(stream.fileno())
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                stream.seek(0)
                # Scan only for private-key envelopes; no content is printed.
                carry = b''
                while block := stream.read(1024 * 1024):
                    chunk = carry + block
                    if b'PRIVATE KEY-----' in chunk:
                        raise RuntimeError('Private key detected in public evidence')
                    carry = chunk[-64:]
                stream.seek(0)
                member = tarfile.TarInfo(name)
                member.size, member.mode, member.mtime = before.st_size, 0o600, before.st_mtime
                tar.addfile(member, stream)
                after = os.fstat(stream.fileno())
                now = path.stat()
                identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
                if identity(before) != identity(after) or identity(before) != identity(now):
                    raise RuntimeError('Evidence changed during export: ' + name)
            records.append({'local': name, 'remote': str(path), 'bytes': before.st_size, 'sha256': digest})
        manifest = json.dumps({'schema': 1, 'files': records, 'created_utc_ns': time.time_ns()}, indent=2).encode()
        member = tarfile.TarInfo(MANIFEST)
        member.size, member.mode = len(manifest), 0o600
        tar.addfile(member, io.BytesIO(manifest))
    archive.chmod(0o600)
    owner = pwd.getpwnam('huy').pw_uid
    os.chown(archive, owner, -1)
    os.chown(output, owner, -1)
    receipt = {'archive': str(archive), 'archive_sha256': sha(archive), 'files': len(records),
               'bytes_uncompressed': planned_bytes, 'archive_bytes': archive.stat().st_size}
    (output / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(receipt), flush=True)


def unpack(archive, output, expected_hash, maximum_bytes=4 * 2**30):
    if sha(archive) != expected_hash:
        raise ValueError('Archive checksum mismatch')
    if output.exists():
        raise ValueError('Evidence destination must be new')
    with tarfile.open(archive, 'r:gz') as tar:
        members = tar.getmembers()
        names = [m.name for m in members]
        if len(names) != len(set(names)) or names.count(MANIFEST) != 1:
            raise ValueError('Duplicate or missing archive manifest')
        if any(not m.isfile() or (m.name != MANIFEST and not public_name(m.name)) for m in members):
            raise ValueError('Unsafe archive member')
        if sum(m.size for m in members) > maximum_bytes:
            raise ValueError('Archive exceeds registered extraction budget')
        manifest = json.load(tar.extractfile(MANIFEST))
        records = {r['local']: r for r in manifest['files']}
        if len(records) != len(manifest['files']) or set(records) != set(names) - {MANIFEST}:
            raise ValueError('Manifest member set mismatch')
        for member in members:
            if member.name != MANIFEST and records[member.name]['bytes'] != member.size:
                raise ValueError('Manifest size mismatch')
        output.mkdir(parents=True)
        for member in members:
            if member.name == MANIFEST:
                continue
            target = output.joinpath(*PurePosixPath(member.name).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as stream, tar.extractfile(member) as source:
                shutil.copyfileobj(source, stream)
            record = records[member.name]
            if sha(target) != record['sha256']:
                raise ValueError('Evidence file checksum mismatch: ' + member.name)
            record['remote_sha256_verified'] = True
        receipt = {'status': 'PASS', 'time_utc_ns': time.time_ns(), 'files': list(records.values()),
                   'archive_sha256': expected_hash, 'verification': 'remote snapshot hashes plus local archive and every file'}
        (output / 'copy-verification.json').write_text(json.dumps(receipt, indent=2) + '\n')
        return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--remote-root', required=True, type=Path)
    parser.add_argument('--include', action='append')
    args = parser.parse_args()
    export(args.remote_root, args.include)
