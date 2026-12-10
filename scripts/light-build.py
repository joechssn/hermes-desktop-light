#!/usr/bin/env python3
"""Build then package the pinned upstream Windows x64 Light application."""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import zipfile

UPSTREAM = 'https://github.com/NousResearch/hermes-agent'
TAG = re.compile(r'v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)', re.ASCII)
COMMIT = re.compile(r'[a-f0-9]{40}')
CLAIM = re.compile(r'rc\.[1-9]\d*-v\d+\.\d+\.\d+', re.ASCII)
KNOWN_CLAIMS = {'v1.0.0': ('rc.3-v1.0.0', '6d0397d3560ba4e56b6e2342b20f2f38421b4dc8')}
GIB = 1024 ** 3


def capture(argv, cwd=None):
    return subprocess.check_output(argv, cwd=cwd, text=True, encoding='utf-8').strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def find_claim(refs, tag, sha):
    prefix = 'refs/tags/'
    matches = []
    for ref, obj in refs.items():
        name = ref.removeprefix(prefix)
        if CLAIM.fullmatch(name) and name.endswith('-' + tag) and refs.get(ref + '^{}') == sha:
            matches.append((name, obj))
    known = KNOWN_CLAIMS.get(tag)
    if known:
        require(known in matches, 'Known stable claim object or its peeled commit does not match upstream')
        return known
    require(len(matches) == 1, 'Stable release claim absent or ambiguous; verify upstream’s published claim before building')
    return matches[0]


def build(src, tag, sha):
    require(platform.system() == 'Windows' and platform.machine().upper() in {'AMD64', 'X86_64'}, 'Windows x64 required')
    require(not src.exists(), 'Use a new short build path')
    stats = shutil.disk_usage(src.parent)
    print(f'build_volume_free_bytes={stats.free}', flush=True)
    require(stats.free >= 12 * GIB, 'Need 12 GiB of free build volume')
    known = KNOWN_CLAIMS.get(tag)
    claim_pattern = known[0] if known else f'rc.*-{tag}'
    refs = capture(['git', 'ls-remote', '--exit-code', UPSTREAM + '.git', f'refs/tags/{tag}', f'refs/tags/{tag}^{{}}', f'refs/tags/{claim_pattern}', f'refs/tags/{claim_pattern}^{{}}'])
    found = dict((ref, commit) for commit, ref in (row.split() for row in refs.splitlines()))
    require(found.get(f'refs/tags/{tag}^{{}}', found.get(f'refs/tags/{tag}')) == sha, 'Official stable tag does not resolve to provided commit')
    claim, claim_sha = find_claim(found, tag, sha)
    subprocess.run(['git', 'clone', '--depth', '1', '--branch', tag, '--single-branch', '--config', 'core.longpaths=true', UPSTREAM + '.git', str(src)], check=True)
    require(capture(['git', 'rev-parse', 'HEAD'], src) == sha, 'Checkout identity mismatch')
    require(not capture(['git', 'status', '--porcelain'], src), 'Checkout not clean')
    claim_ref = f'refs/tags/{claim}'
    subprocess.run(['git', 'fetch', '--no-tags', '--depth', '1', 'origin', f'{claim_ref}:{claim_ref}'], cwd=src, check=True)
    require(capture(['git', 'rev-parse', claim_ref], src) == claim_sha and
            capture(['git', 'rev-parse', claim_ref + '^{commit}'], src) == sha, 'Fetched stable claim did not match admitted refs')
    print(f'upstream_stable_claim={claim} object={claim_sha}', flush=True)
    env = dict(os.environ, RELEASE_CLAIM_TAG=claim, RELEASE_CLAIM_OBJECT=claim_sha)
    subprocess.run([sys.executable, 'scripts/bundles/desktop.py', f'--tag={tag}', '--variant', 'light'], cwd=src, check=True, env=env)
    require(capture(['git', 'rev-parse', 'HEAD'], src) == sha, 'Checkout identity changed')
    require(not capture(['git', 'status', '--porcelain', '-uno'], src), 'Tracked upstream files changed')


def pe_machine(exe):
    with exe.open('rb') as file:
        require(file.read(2) == b'MZ', 'Not a PE image')
        file.seek(0x3C)
        pe = struct.unpack('<I', file.read(4))[0]
        file.seek(pe)
        require(file.read(4) == b'PE\0\0', 'Invalid PE magic')
        return struct.unpack('<H', file.read(2))[0]


def asar_header(archive):
    with archive.open('rb') as handle:
        size_pickle_payload, header_size, header_payload, chars = struct.unpack('<4I', handle.read(16))
        require(size_pickle_payload == 4 and chars <= header_payload <= header_size <= 64 * 1024 ** 2, 'Malformed ASAR header')
        header = json.loads(handle.read(chars))
        start = 8 + header_size
        package = header['files']['package.json']
        require(not package.get('unpacked'), 'Electron package.json not in ASAR')
        handle.seek(start + int(package['offset']))
        app = json.loads(handle.read(package['size']))
        return header['files'], app


def members(files, root=PurePosixPath()):
    for name, entry in files.items():
        path = root / name
        yield path
        yield from members(entry.get('files', {}), path)


def assert_no_runtime(paths):
    for path in paths:
        parts = [p.lower() for p in path.parts]
        name = parts[-1]
        blocked = {'agent-payload', 'hermes_cli', 'site-packages', 'uv.exe', 'pip.exe', 'hermes-agent.exe', 'hermes-acp.exe', 'hermes.exe'}
        require(not (set(parts) & blocked or re.fullmatch(r'python(?:w|\d{1,3}w?)?\.(?:exe|dll|zip)', name) or name.endswith('.pyd')), f'Unexpected local Agent/Python member: {path}')


def validate(src, tag, sha):
    require(capture(['git', 'rev-parse', 'HEAD'], src) == sha, 'Checkout identity mismatch')
    release = src / 'apps/desktop/release'
    matches = [f for folder in release.glob('win*-unpacked') for f in folder.glob('Hermes Light.exe')]
    require(len(matches) == 1, 'Expected exactly one unpacked Hermes Light executable')
    exe = matches[0]
    app = exe.parent
    resources = app / 'resources'
    for path in (resources / 'app.asar', app / 'icudtl.dat', app / 'resources.pak', app / 'LICENSE.electron.txt', app / 'LICENSES.chromium.html'):
        require(path.is_file(), f'Missing application/runtime/license file: {path.name}')
    stamp = json.loads((resources / 'install-stamp.json').read_text(encoding='utf-8-sig'))
    require(stamp.get('tag') == tag and stamp.get('commit') == sha and stamp.get('dirty') is False, 'Wrong embedded provenance')
    require(stamp.get('baseVersion') == tag[1:] and stamp.get('payload') == 'light' and stamp.get('updateMechanism') == 'external' and not stamp.get('runtime'), 'Wrong embedded version, payload, or updater')
    entries, manifest = asar_header(resources / 'app.asar')
    require(manifest['version'] == tag[1:], 'Electron app version mismatch')
    require(manifest.get('main') and PurePosixPath(manifest['main']) in set(members(entries)), 'Missing Electron main entry point')
    # Inventory both on-disk dependencies and the actual packed tree.
    assert_no_runtime(PurePosixPath(f.relative_to(app).as_posix()) for f in app.rglob('*'))
    assert_no_runtime(members(entries))
    require(pe_machine(exe) == 0x8664, 'Desktop executable is not x64')
    package_json = json.loads((src / 'apps/desktop/package.json').read_text(encoding='utf-8'))
    return exe, stamp, package_json['devDependencies']['electron']


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def package(src, tag, sha, out, smoke, doc):
    exe, stamp, electron = validate(src, tag, sha)
    require(smoke.is_file(), 'Missing native smoke receipt')
    observed = json.loads(smoke.read_text(encoding='utf-8-sig'))
    require(observed.get('result') == 'pass', 'Windows native acceptance did not pass')
    sign = capture(['pwsh', '-NoProfile', '-NonInteractive', '-Command', '(Get-AuthenticodeSignature -LiteralPath $env:HERMES_LIGHT_SIGNATURE_PATH).Status.ToString()'])
    require(sign == 'NotSigned', 'Unexpected Authenticode status for independently built executable')
    out.mkdir()
    filename = f'Hermes-Desktop-Light-{tag}-windows-x64.zip'
    archive = out / filename
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED, compresslevel=5) as z:
        for file in sorted(exe.parent.rglob('*')):
            require(not file.is_symlink(), 'Symlink unexpectedly present in portable tree')
            if file.is_file():
                z.write(file, file.relative_to(exe.parent).as_posix())
        z.write(src / 'LICENSE', 'LICENSE.upstream.txt')
        z.write(doc, 'README.txt')
    with zipfile.ZipFile(archive) as z:
        require(z.testzip() is None, 'Portable ZIP CRC check failed')
    size = archive.stat().st_size
    require(0 < size < 512 * 1024 ** 2, 'Archive exceeds this pipeline’s 512 MiB ceiling')
    digest = sha256(archive)
    (out / (filename + '.sha256')).write_text(f'{digest}  {filename}\n', encoding='ascii')
    manifest = {'filename': filename, 'bytes': size, 'sha256': digest, 'architecture': 'x64',
                'source': UPSTREAM, 'tag': tag, 'commit': sha, 'desktop_version': tag[1:],
                'locked_electron': electron, 'executable': exe.name, 'executable_sha256': sha256(exe),
                'executable_authenticode': sign, 'zip_signed': False, 'publisher': 'Independent build, not a Nous Research distribution',
                'build_stamp': stamp, 'native_acceptance': observed,
                'build_run_id': os.environ.get('GITHUB_RUN_ID'), 'distribution_commit': os.environ.get('GITHUB_SHA'),
                'runner_image_os': os.environ.get('ImageOS'), 'runner_image_version': os.environ.get('ImageVersion')}
    (out / 'build-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({k: manifest[k] for k in ('filename','bytes','sha256','executable_authenticode')}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('phase', choices=['build', 'validate', 'package'])
    parser.add_argument('source', type=Path)
    parser.add_argument('tag')
    parser.add_argument('commit')
    parser.add_argument('--out', type=Path)
    parser.add_argument('--smoke', type=Path)
    parser.add_argument('--doc', type=Path)
    args = parser.parse_args()
    require(TAG.fullmatch(args.tag) and COMMIT.fullmatch(args.commit), 'Use an exact stable vX.Y.Z tag and a full lowercase commit SHA')
    src = args.source.resolve()
    if args.phase == 'build':
        build(src, args.tag, args.commit)
    elif args.phase == 'validate':
        exe, _, _ = validate(src, args.tag, args.commit)
        print(exe)
    else:
        require(args.out and args.smoke and args.doc, 'Package requires outputs, smoke and docs paths')
        exe, _, _ = validate(src, args.tag, args.commit)
        os.environ['HERMES_LIGHT_SIGNATURE_PATH'] = str(exe)
        package(src, args.tag, args.commit, args.out, args.smoke, args.doc)


if __name__ == '__main__':
    main()
