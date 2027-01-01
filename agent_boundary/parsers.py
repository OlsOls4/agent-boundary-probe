"""Strict parsers for JSON, JSONC, YAML and TOML agent configs."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Tuple


class ParseError(ValueError):
    """Raised when a config cannot be inspected safely."""


def _reject_duplicates(pairs: list) -> Dict[str, Any]:
    """
    @brief Build a dict while rejecting duplicate keys.
    @param pairs Key/value pairs from the JSON object hook.
    """
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ParseError(f'duplicate key: {key!r}')
        out[key] = value
    return out


def parse_json(text: str) -> Any:
    """
    @brief Strict JSON parse with duplicate-key rejection.
    @param text UTF-8 decoded JSON text.
    """
    if text.startswith('\ufeff'):
        text = text[1:]
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ParseError(str(exc)) from exc


def _reject_constant(name: str) -> None:
    """
    @brief Reject non-standard JSON constants such as NaN.
    @param name Constant token name.
    """
    raise ParseError(f'non-standard JSON constant: {name}')


_JSONC_LINE = re.compile(r'(?://[^\n]*)')
_JSONC_BLOCK = re.compile(r'/\*.*?\*/', re.DOTALL)


def strip_jsonc(text: str) -> str:
    """
    @brief Strip // and /* */ comments and trailing commas from JSONC.
    @param text JSONC source text.
    """
    if text.startswith('\ufeff'):
        text = text[1:]
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    escape = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == '\\':
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == '/' and i + 1 < n and text[i + 1] == '/':
            i += 2
            while i < n and text[i] != '\n':
                i += 1
            continue
        if ch == '/' and i + 1 < n and text[i + 1] == '*':
            i += 2
            while i + 1 < n and not (text[i] == '*' and text[i + 1] == '/'):
                i += 1
            i = min(i + 2, n)
            continue
        out.append(ch)
        i += 1
    cleaned = ''.join(out)
    cleaned = re.sub(r',\s*([}\]])', r'\1', cleaned)
    return cleaned


def parse_jsonc(text: str) -> Any:
    """
    @brief Parse JSONC used by Cursor/VS Code MCP configs.
    @param text JSONC source text.
    """
    return parse_json(strip_jsonc(text))


def parse_yaml(text: str) -> Any:
    """
    @brief Parse YAML with a safe loader and basic hardening.
    @param text YAML source text.
    """
    try:
        import yaml
    except ImportError as exc:
        raise ParseError('PyYAML is required for YAML configs') from exc

    class StrictSafeLoader(yaml.SafeLoader):
        pass

    def construct_mapping(loader: yaml.SafeLoader, node: yaml.Node, deep: bool = False) -> Dict[str, Any]:
        mapping: Dict[str, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ParseError(f'non-string YAML key: {key!r}')
            if key in mapping:
                raise ParseError(f'duplicate YAML key: {key!r}')
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    StrictSafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        construct_mapping,
    )
    try:
        docs = list(yaml.load_all(text, Loader=StrictSafeLoader))
    except yaml.YAMLError as exc:
        raise ParseError(str(exc)) from exc
    if len(docs) != 1:
        raise ParseError(f'expected exactly one YAML document, got {len(docs)}')
    return docs[0]


def parse_toml(text: str) -> Any:
    """
    @brief Parse TOML via the Python 3.13 stdlib tomllib module.
    @param text TOML source text.
    """
    import tomllib
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ParseError(str(exc)) from exc


def parse_config(path: str, data: bytes) -> Tuple[Optional[Any], Optional[str]]:
    """
    @brief Parse config bytes according to path suffix / name.
    @param path Relative config path.
    @param data Raw file bytes.
    """
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        return None, f'invalid UTF-8: {exc}'
    lower = path.lower()
    try:
        if lower.endswith(('.mcp.json',)) or path.endswith('/mcp.json') or path in {
            '.cursor/mcp.json', '.vscode/mcp.json',
        }:
            # Cursor/VS Code MCP configs are JSONC.
            if path.endswith('mcp.json') and ('cursor' in path or 'vscode' in path or path == '.mcp.json'):
                if path in {'.cursor/mcp.json', '.vscode/mcp.json'} or path.endswith('/mcp.json'):
                    return parse_jsonc(text), None
        if lower.endswith('.json') or lower.endswith('.jsonc'):
            if 'mcp.json' in lower and ('.cursor/' in path or '.vscode/' in path):
                return parse_jsonc(text), None
            # VS Code tasks.json commonly carries // comments and trailing commas.
            if lower.endswith('tasks.json') and (path == '.vscode/tasks.json' or '/.vscode/' in path):
                return parse_jsonc(text), None
            return parse_json(text), None
        if lower.endswith(('.yaml', '.yml')):
            return parse_yaml(text), None
        if lower.endswith('.toml'):
            return parse_toml(text), None
        return parse_json(text), None
    except ParseError as exc:
        return None, str(exc)


def line_of_substring(text: str, needle: str) -> Optional[int]:
    """
    @brief Return 1-based line number of the first needle occurrence.
    @param text Full file text.
    @param needle Substring to locate.
    """
    idx = text.find(needle)
    if idx < 0:
        return None
    return text.count('\n', 0, idx) + 1
