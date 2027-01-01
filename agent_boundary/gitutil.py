"""Safe Git helpers for reading trees and blobs without shell evaluation."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from typing import Dict, Iterable, List, Optional, Tuple

SHA40 = re.compile(r'^[0-9a-f]{40}$')
RESERVED_PREFIXES = (
    '.agent-boundary-plan',
    '.agent-boundary-trace-base',
    '.agent-boundary-trace-head',
    '.agent-boundary-in-',
    '.probe-plan',
    '.probe-in-',
    '.probe-trace-',
)


def is_sha40(value: str) -> bool:
    """
    @brief Return True when value is a 40-character lowercase hex SHA.
    @param value Candidate revision string.
    """
    return bool(SHA40.fullmatch(value or ''))


def git_cmd(*args: str, cwd: Optional[str] = None, binary: bool = False) -> bytes | str:
    """
    @brief Run git with hardened config and an argument list (never a shell).
    @param args Git arguments after the binary name.
    @param cwd Working directory for the command.
    @param binary When True, return raw bytes instead of decoded text.
    """
    cmd = [
        'git',
        '-c', 'core.fsmonitor=false',
        '-c', 'core.hooksPath=/dev/null',
        *args,
    ]
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        close_fds=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode('utf-8', 'replace')
        raise RuntimeError(f'git {" ".join(args)} failed ({proc.returncode}): {err}')
    if binary:
        return proc.stdout
    return proc.stdout.decode('utf-8', 'replace')


def resolve_base_revision(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """
    @brief Read CHAINGUARD_BASE_REVISION when present and valid.
    @param env Environment mapping to read; defaults to os.environ.
    """
    env = env or os.environ
    value = (env.get('CHAINGUARD_BASE_REVISION') or '').strip()
    if not value:
        return None
    if not is_sha40(value):
        raise ValueError(f'invalid CHAINGUARD_BASE_REVISION: {value!r}')
    return value


def head_sha(cwd: Optional[str] = None) -> str:
    """
    @brief Return the checked-out HEAD commit SHA.
    @param cwd Repository working directory.
    """
    sha = str(git_cmd('rev-parse', 'HEAD', cwd=cwd)).strip()
    if not is_sha40(sha):
        raise RuntimeError(f'unexpected HEAD revision: {sha!r}')
    return sha


def list_tree(rev: str, cwd: Optional[str] = None) -> Dict[str, Tuple[str, str]]:
    """
    @brief List a revision tree as path -> (mode, blob_sha).
    @param rev Git revision (commit SHA).
    @param cwd Repository working directory.
    """
    if not is_sha40(rev):
        raise ValueError(f'revision must be 40-hex: {rev!r}')
    raw = git_cmd('ls-tree', '-r', '-z', rev, cwd=cwd, binary=True)
    assert isinstance(raw, (bytes, bytearray))
    out: Dict[str, Tuple[str, str]] = {}
    for entry in raw.split(b'\0'):
        if not entry:
            continue
        meta, path_b = entry.split(b'\t', 1)
        mode_b, _type_b, sha_b = meta.split(b' ', 2)
        path = path_b.decode('utf-8', 'surrogateescape')
        if any(path == p or path.startswith(p) for p in RESERVED_PREFIXES):
            continue
        out[path] = (mode_b.decode('ascii'), sha_b.decode('ascii'))
    return out


def cat_blob(blob_sha: str, cwd: Optional[str] = None) -> bytes:
    """
    @brief Read raw blob bytes by SHA.
    @param blob_sha Blob object SHA.
    @param cwd Repository working directory.
    """
    if not is_sha40(blob_sha):
        raise ValueError(f'blob sha must be 40-hex: {blob_sha!r}')
    data = git_cmd('cat-file', 'blob', blob_sha, cwd=cwd, binary=True)
    assert isinstance(data, (bytes, bytearray))
    return bytes(data)


def cat_blobs_batch(blob_shas: Iterable[str], cwd: Optional[str] = None) -> Dict[str, bytes]:
    """
    @brief Batch-read blobs via git cat-file --batch.
    @param blob_shas Blob SHAs to fetch.
    @param cwd Repository working directory.
    """
    wanted = [s for s in blob_shas if is_sha40(s)]
    if not wanted:
        return {}
    payload = '\n'.join(wanted) + '\n'
    proc = subprocess.run(
        ['git', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null',
         'cat-file', '--batch'],
        input=payload.encode('ascii'),
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        close_fds=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode('utf-8', 'replace'))
    out: Dict[str, bytes] = {}
    data = proc.stdout
    i = 0
    while i < len(data):
        nl = data.find(b'\n', i)
        if nl < 0:
            break
        header = data[i:nl].decode('ascii', 'replace')
        i = nl + 1
        parts = header.split()
        if len(parts) < 3 or parts[1] == 'missing':
            continue
        sha, _kind, size_s = parts[0], parts[1], parts[2]
        size = int(size_s)
        blob = data[i:i + size]
        i += size + 1  # trailing newline after blob
        out[sha] = blob
    return out


def materialize_paths(
    rev: str,
    paths: List[str],
    dest_dir: str,
    cwd: Optional[str] = None,
    tree: Optional[Dict[str, Tuple[str, str]]] = None,
) -> Dict[str, str]:
    """
    @brief Materialize selected paths from Git blobs into dest_dir.
    @param rev Revision to read.
    @param paths Relative paths to export.
    @param dest_dir Destination directory.
    @param cwd Repository working directory.
    @param tree Optional precomputed tree map.
    """
    tree = tree or list_tree(rev, cwd=cwd)
    selected = {p: tree[p] for p in paths if p in tree}
    blobs = cat_blobs_batch([sha for _mode, sha in selected.values()], cwd=cwd)
    written: Dict[str, str] = {}
    for path, (mode, sha) in selected.items():
        target = os.path.join(dest_dir, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        content = blobs.get(sha)
        if content is None:
            content = cat_blob(sha, cwd=cwd)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(target, flags, 0o755 if mode == '100755' else 0o644)
        try:
            os.write(fd, content)
        finally:
            os.close(fd)
        written[path] = sha
    return written


def sha256_bytes(data: bytes) -> str:
    """
    @brief Return lowercase hex SHA-256 of data.
    @param data Raw bytes.
    """
    return hashlib.sha256(data).hexdigest()


def git_blob_sha(data: bytes) -> str:
    """
    @brief Return the Git blob object id (SHA-1) for raw file bytes.
    @param data Raw blob contents (no header).
    """
    # Match `git hash-object` so fixture-mode fingerprints equal git-mode ones.
    header = f'blob {len(data)}\0'.encode('ascii')
    return hashlib.sha1(header + data).hexdigest()


def canonical_json_sha256(obj: object) -> str:
    """
    @brief SHA-256 of canonical JSON (sorted keys, compact separators).
    @param obj JSON-serialisable object.
    """
    import json
    raw = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return sha256_bytes(raw)
