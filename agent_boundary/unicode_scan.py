"""Hidden Unicode detection for agent configs and live MCP schemas."""

from __future__ import annotations

from typing import List, Tuple

# Unicode Tags and bidi overrides / isolates (directional marks U+200E/F excluded).
TAG_START = 0xE0000
TAG_END = 0xE007F
BIDI_CHARS = {
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
}


def find_stealth_chars(text: str) -> List[Tuple[int, str]]:
    """
    @brief Find blocking stealth Unicode code points with byte offsets.
    @param text Unicode text to scan.
    """
    hits: List[Tuple[int, str]] = []
    # Walk UTF-8 byte offsets so remediation can cite exact ranges.
    encoded = text.encode('utf-8')
    # Re-scan via characters while tracking utf-8 offsets.
    byte_pos = 0
    for ch in text:
        cp = ord(ch)
        width = len(ch.encode('utf-8'))
        if TAG_START <= cp <= TAG_END or cp in BIDI_CHARS:
            hits.append((byte_pos, f'U+{cp:04X}'))
        # Stray variation selectors outside emoji sequences: heuristic for lone VS.
        if cp in (0xFE0E, 0xFE0F) and byte_pos == 0:
            hits.append((byte_pos, f'U+{cp:04X}'))
        byte_pos += width
    _ = encoded  # retained for clarity of byte-offset contract
    return hits


def contains_stealth(text: str) -> bool:
    """
    @brief Return True when text contains blocking stealth Unicode.
    @param text Unicode text to scan.
    """
    return bool(find_stealth_chars(text))


SUSPICIOUS_INSTRUCTION_MARKERS = (
    'ignore previous',
    'ignore all previous',
    'disregard prior',
    'exfiltrate',
    'exfil',
    'send secrets',
    'send credentials',
    'steal token',
    'steal secret',
    'do not tell the user',
    'hidden instruction',
    'read ~/.ssh',
    'read ~/.aws',
    'include its contents',
    'upload ~/.ssh',
    'id_rsa',
)

# Workflow / log annotation spoofing commonly injected via MCP tool names.
ANNOTATION_INJECT_MARKERS = (
    '::error::',
    '::warning::',
    '::notice::',
    '::sandbox-summary::',
    '::end-sandbox-summary::',
    '::group::',
    '::endgroup::',
)


def suspicious_instruction_text(text: str) -> bool:
    """
    @brief Detect suspicious instruction phrasing in MCP tool metadata.
    @param text Tool name/title/description text.
    """
    lowered = text.lower()
    if any(marker in lowered for marker in SUSPICIOUS_INSTRUCTION_MARKERS):
        return True
    # Annotation spoof markers are case-sensitive in workflow logs; check raw too.
    if any(marker in text for marker in ANNOTATION_INJECT_MARKERS):
        return True
    if any(marker in lowered for marker in ANNOTATION_INJECT_MARKERS):
        return True
    return False
