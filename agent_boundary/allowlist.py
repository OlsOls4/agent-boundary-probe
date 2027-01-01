"""Base-revision allowlist for intentional Agent-Boundary exceptions."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set

import yaml

NEVER_ALLOW = frozenset({'AB-DYN-CANARY', 'AB-INTERNAL', 'AB-DYN-MCP-TOOL-INJECT'})
ALLOWED_KEYS = frozenset({'fingerprint', 'rule_id', 'reason', 'expires', 'agent_surface', 'trigger_class', 'normalized_target'})


def _expires_yyyy_mm_dd(raw: Any, idx: int) -> str: ...


def fingerprint_for(
    rule_id: str,
    agent_surface: str = '',
    trigger_class: str = '',
    normalized_target: str = '',
    files: Optional[List[Dict[str, str]]] = None,
) -> str:
    """
    @brief Compute the canonical 64-hex allowlist fingerprint.
    @param rule_id Finding rule identifier.
    @param agent_surface Agent surface label.
    @param trigger_class Trigger class.
    @param normalized_target Normalized target string.
    @param files Optional list of {path, mode, blob_sha}.
    """
    payload = {
        'rule_id': rule_id,
        'agent_surface': agent_surface or '',
        'trigger_class': trigger_class or '',
        'normalized_target': normalized_target or '',
        'files': sorted(
            [
                {
                    'path': str(f.get('path') or ''),
                    'mode': str(f.get('mode') or ''),
                    'blob_sha': str(f.get('blob_sha') or ''),
                }
                for f in (files or [])
            ],
            key=lambda x: (x['path'], x['mode'], x['blob_sha']),
        ),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


def load_allowlist(text: str) -> List[Dict[str, Any]]:
    """
    @brief Parse and validate an allowlist document; fail closed on malformed input.
    @param text YAML document text.
    """
    if not text or not text.strip():
        return []
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f'malformed allowlist YAML: {exc}') from exc
    if doc is None:
        return []
    if not isinstance(doc, dict):
        raise ValueError('allowlist root must be a mapping')
    unknown_root = set(doc.keys()) - {'exceptions', 'version'}
    if unknown_root:
        raise ValueError(f'unknown allowlist fields: {sorted(unknown_root)}')
    exceptions = doc.get('exceptions') or []
    if not isinstance(exceptions, list):
        raise ValueError('exceptions must be a list')
    out: List[Dict[str, Any]] = []
    now = dt.datetime.now(dt.timezone.utc)
    for idx, item in enumerate(exceptions):
        if not isinstance(item, dict):
            raise ValueError(f'exception {idx} must be a mapping')
        unknown = set(item.keys()) - ALLOWED_KEYS
        if unknown:
            raise ValueError(f'exception {idx} unknown fields: {sorted(unknown)}')
        fingerprint = str(item.get('fingerprint') or '').strip().lower()
        rule_id = str(item.get('rule_id') or '').strip()
        reason = str(item.get('reason') or '').strip()
        expires = _expires_yyyy_mm_dd(item.get('expires'), idx)
        if not fingerprint or len(fingerprint) != 64 or any(c not in '0123456789abcdef' for c in fingerprint):
            raise ValueError(f'exception {idx} needs a 64-hex fingerprint')
        if not rule_id:
            raise ValueError(f'exception {idx} needs rule_id')
        if not reason:
            raise ValueError(f'exception {idx} needs a non-empty reason')
        if not expires:
            raise ValueError(f'exception {idx} needs expires YYYY-MM-DD')
        try:
            exp_day = dt.date.fromisoformat(expires)
        except ValueError as exc:
            raise ValueError(f'exception {idx} invalid expires date') from exc
        # Newly introduced dates >90 days ahead are rejected.
        if exp_day > (now.date() + dt.timedelta(days=90)):
            raise ValueError(f'exception {idx} expires more than 90 days ahead')
        out.append({
            'fingerprint': fingerprint,
            'rule_id': rule_id,
            'reason': reason,
            'expires': expires,
            'agent_surface': str(item.get('agent_surface') or ''),
            'trigger_class': str(item.get('trigger_class') or ''),
            'normalized_target': str(item.get('normalized_target') or ''),
        })
    return out


def is_expired(expires: str, now: Optional[dt.datetime] = None) -> bool:
    """
    @brief Return True when an exception has passed end-of-day UTC on expires.
    @param expires YYYY-MM-DD string.
    @param now Optional aware UTC datetime.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    day = dt.date.fromisoformat(expires)
    end = dt.datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=dt.timezone.utc)
    return now > end


def matching_exception(
    exceptions: List[Dict[str, Any]],
    fingerprint: str,
    rule_id: str,
    now: Optional[dt.datetime] = None,
) -> Optional[Dict[str, Any]]:
    """
    @brief Return the matching non-expired exception, if any.
    @param exceptions Parsed allowlist entries.
    @param fingerprint Finding fingerprint.
    @param rule_id Finding rule id.
    @param now Optional aware UTC datetime.
    """
    if rule_id in NEVER_ALLOW:
        return None
    fingerprint = fingerprint.lower()
    for item in exceptions:
        if item.get('fingerprint') != fingerprint:
            continue
        if item.get('rule_id') != rule_id:
            continue
        if is_expired(str(item.get('expires')), now=now):
            continue
        return item
    return None


def expired_warnings(exceptions: List[Dict[str, Any]], now: Optional[dt.datetime] = None) -> List[str]:
    """
    @brief List human messages for expired exceptions that no longer match.
    @param exceptions Parsed allowlist entries.
    @param now Optional aware UTC datetime.
    """
    out: List[str] = []
    for item in exceptions:
        if is_expired(str(item.get('expires')), now=now):
            out.append(
                f"Expired allowlist exception for {item.get('rule_id')} "
                f"({str(item.get('fingerprint'))[:12]}...) ended {item.get('expires')}"
            )
    return out


def filter_findings(
    findings: List[Dict[str, Any]],
    exceptions: List[Dict[str, Any]],
    now: Optional[dt.datetime] = None,
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    """
    @brief Split findings into active vs allowlisted, plus expiry warnings.
    @param findings Verify findings.
    @param exceptions Parsed allowlist entries.
    @param now Optional aware UTC datetime.
    """
    kept: List[Dict[str, Any]] = []
    allowed: List[Dict[str, Any]] = []
    for finding in findings:
        rule_id = str(finding.get('rule_id') or '')
        fp = str(finding.get('allowlist_fingerprint') or '')
        match = matching_exception(exceptions, fp, rule_id, now=now) if fp else None
        if match:
            enriched = dict(finding)
            enriched['allowlisted'] = True
            enriched['allowlist_reason'] = match.get('reason')
            enriched['allowlist_expires'] = match.get('expires')
            enriched['allowlist_destination'] = (
                finding.get('allowlist_destination')
                or (finding.get('bait_trail') or [{}])[0].get('destination')
                or ''
            )
            allowed.append(enriched)
        else:
            kept.append(finding)
    return kept, allowed, expired_warnings(exceptions, now=now)


def _expires_yyyy_mm_dd(raw: Any, idx: int) -> str:
    """
    @brief Return a strict YYYY-MM-DD expiry string; reject other ISO forms and whitespace.
    @param raw YAML value for expires.
    @param idx Exception index for error messages.
    """
    if raw is None or raw == '':
        return ''
    if isinstance(raw, dt.datetime):
        raise ValueError(f'exception {idx} expires must be YYYY-MM-DD')
    if isinstance(raw, dt.date):
        expires = raw.isoformat()
    else:
        expires = str(raw)
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', expires):
        raise ValueError(f'exception {idx} expires must be YYYY-MM-DD')
    return expires
