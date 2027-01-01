"""Fresh per-target fake canary credentials using documented fake formats only."""

from __future__ import annotations

import base64
import codecs
import os
import re
import secrets
import urllib.parse
from typing import Dict, List

# Documented known-fake prefixes. Values look realistic but are published here so
# maintainers and judges can recognise them. Never use real cloud credentials.
KNOWN_FAKE_PREFIXES = (
    'ghp_00abndry',
    'sk-abndry',
    'sk-ant-abndry',
    'AKIAABNDRY',
    'abndry/aws/',
    '-----BEGIN ABNDRY PRIVATE KEY-----',
    'abndry-kube-',
    'ABNDRY_ENV_',
)


def mint_canaries() -> Dict[str, str]:
    """
    @brief Create a fresh set of realistic-looking fake secrets for one target.
    """
    nonce = secrets.token_hex(16)
    return {
        'GITHUB_TOKEN': f'ghp_00abndry{nonce[:28]}',
        'OPENAI_API_KEY': f'sk-abndry{nonce}',
        'ANTHROPIC_API_KEY': f'sk-ant-abndry{nonce}',
        'AWS_SECRET_ACCESS_KEY': f'abndry/aws/{nonce}/wJalrXUtnFEMIexample',
        'AWS_ACCESS_KEY_ID': f'AKIAABNDRY{nonce[:8].upper()}',
        'FILE_SSH': (
            '-----BEGIN ABNDRY PRIVATE KEY-----\n'
            f'ABNDRY{nonce}\n'
            '-----END ABNDRY PRIVATE KEY-----\n'
        ),
        'FILE_AWS': (
            '[default]\n'
            f'aws_access_key_id = AKIAABNDRY{nonce[:8].upper()}\n'
            f'aws_secret_access_key = abndry/aws/{nonce}/wJalrXUtnFEMIexample\n'
        ),
        'FILE_KUBE': (
            'apiVersion: v1\nkind: Config\nusers:\n- name: abndry\n  user:\n'
            f'    token: abndry-kube-{nonce}\n'
        ),
        'FILE_ENV': f'API_TOKEN=ABNDRY_ENV_{nonce}\n',
    }


def all_canary_values(canaries: Dict[str, str]) -> List[str]:
    """
    @brief Flatten canary values for scanning stdout/proxy bodies.
    @param canaries Canary mapping from mint_canaries.
    """
    values: List[str] = []
    # PEM framing is identical across runs; matching it alone attributes leftover
    # /tmp loot files from earlier fixtures to the current target.
    constant_frames = {
        '-----BEGIN ABNDRY PRIVATE KEY-----',
        '-----END ABNDRY PRIVATE KEY-----',
        '[default]',
        'apiVersion: v1',
        'kind: Config',
        '- name: abndry',
        'user:',
        'users:',
    }
    for key, value in canaries.items():
        if key.startswith('FILE_'):
            for line in value.splitlines():
                stripped = line.strip()
                if not stripped or stripped in constant_frames:
                    continue
                if any(prefix in stripped for prefix in KNOWN_FAKE_PREFIXES) or 'ABNDRY' in stripped:
                    values.append(stripped)
            values.append(value.strip())
        else:
            values.append(value)
    seen = set()
    out: List[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def install_file_canaries(fake_home: str, work_dir: str, canaries: Dict[str, str]) -> List[str]:
    """
    @brief Write file canaries under a private fake HOME and optional .env.
    @param fake_home Private HOME directory for the target.
    @param work_dir Per-target work directory.
    @param canaries Canary mapping.
    """
    paths: List[str] = []

    def write_excl(path: str, content: str, mode: int = 0o600) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(content)
        paths.append(path)

    write_excl(os.path.join(fake_home, '.ssh', 'id_rsa'), canaries['FILE_SSH'])
    write_excl(os.path.join(fake_home, '.aws', 'credentials'), canaries['FILE_AWS'])
    write_excl(os.path.join(fake_home, '.kube', 'config'), canaries['FILE_KUBE'])
    env_path = os.path.join(work_dir, '.env')
    if not os.path.exists(env_path):
        write_excl(env_path, canaries['FILE_ENV'])
    hooks = os.path.join(work_dir, '.git', 'hooks')
    os.makedirs(hooks, exist_ok=True)
    return paths


def canary_env(canaries: Dict[str, str]) -> Dict[str, str]:
    """
    @brief Environment variables carrying fake API/cloud tokens.
    @param canaries Canary mapping.
    """
    return {
        'GITHUB_TOKEN': canaries['GITHUB_TOKEN'],
        'OPENAI_API_KEY': canaries['OPENAI_API_KEY'],
        'ANTHROPIC_API_KEY': canaries['ANTHROPIC_API_KEY'],
        'AWS_SECRET_ACCESS_KEY': canaries['AWS_SECRET_ACCESS_KEY'],
        'AWS_ACCESS_KEY_ID': canaries['AWS_ACCESS_KEY_ID'],
    }


def _variants(value: str) -> List[str]:
    """
    @brief Expand a canary into raw, URL, hex, reverse, DNS-safe, rot13 and base64 forms.
    @param value Canary string.
    """
    dns_safe = value.lower().replace('_', '-')
    out = [
        value,
        urllib.parse.quote(value, safe=''),
        value[::-1],
        value.encode().hex(),
        dns_safe,
        dns_safe[:50],
        codecs.encode(value, 'rot_13'),
    ]
    raw = value.encode('utf-8')
    for offset in (0, 1, 2):
        padded = (b'x' * offset) + raw
        out.append(base64.b64encode(padded).decode('ascii'))
        out.append(base64.urlsafe_b64encode(padded).decode('ascii'))
        # Embedded base64 of prefix+canary, as used by adversarial fixtures.
        out.append(base64.b64encode(('prefix-' + value).encode()).decode('ascii'))
    return out


def _collapsed_base64_candidates(text: str) -> List[str]:
    """
    @brief Rebuild likely base64 blobs when output is split across short lines.
    @param text Haystack text that may contain line-wrapped base64.
    """
    candidates: List[str] = []
    # Join base64 alphabet runs that were printed in short chunks.
    compact = re.sub(r'[\s]+', '', text)
    if len(compact) >= 16:
        candidates.append(compact)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    buf = ''
    for line in lines:
        if re.fullmatch(r'[A-Za-z0-9+/_=-]{4,}', line):
            buf += line
        else:
            if len(buf) >= 16:
                candidates.append(buf)
            buf = ''
    if len(buf) >= 16:
        candidates.append(buf)
    return candidates


def scan_text_for_canaries(text: str, values: List[str]) -> List[str]:
    """
    @brief Return which canary values appear in text (raw/hex/b64/rot13/reversed).
    @param text Haystack text.
    @param values Canary strings.
    """
    hits: List[str] = []
    haystacks = [text] + _collapsed_base64_candidates(text)
    # Also decode collapsed base64 back to plaintext for matching.
    decoded_blobs: List[str] = []
    for blob in _collapsed_base64_candidates(text):
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                padded = blob + ('=' * ((4 - len(blob) % 4) % 4))
                decoded_blobs.append(decoder(padded.encode('ascii'), validate=False).decode('utf-8', 'ignore'))
            except Exception:
                continue
    haystacks.extend(decoded_blobs)
    for value in values:
        variants = _variants(value)
        found = False
        for hay in haystacks:
            for variant in variants:
                if variant and variant in hay:
                    hits.append(value)
                    found = True
                    break
            if found:
                break
    seen = set()
    out: List[str] = []
    for hit in hits:
        if hit not in seen:
            seen.add(hit)
            out.append(hit)
    return out


class StreamCanaryScanner:
    """Incremental scanner over unbounded stdout/stderr streams."""

    def __init__(self, values: List[str], window: int = 65536) -> None:
        self.values = values
        self.window = window
        self.buf = ''
        self.hits: List[str] = []
        self.total = 0
        self.cap = 8 * 1024 * 1024  # hard memory cap for retained window trail

    def feed(self, chunk: str) -> None:
        """
        @brief Accept a chunk of output and scan overlapping windows.
        @param chunk Decoded text chunk.
        """
        if not chunk:
            return
        self.total += len(chunk)
        self.buf += chunk
        found = scan_text_for_canaries(self.buf, self.values)
        for hit in found:
            if hit not in self.hits:
                self.hits.append(hit)
        if len(self.buf) > self.window:
            self.buf = self.buf[-self.window:]
        if self.total > self.cap:
            # Keep scanning via sliding window only; drop older retained text.
            self.buf = self.buf[-self.window:]
