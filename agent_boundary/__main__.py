"""CLI entrypoints for plan, detonate, verify, and local fixture analysis."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import traceback
from typing import Optional

from . import detonate, gitutil, plan, verify


def _safe_out_dir(requested: str, cwd: Optional[str] = None) -> str:
    """
    @brief On local runs, redirect outs that land inside the repo to /var/tmp.
    @param requested Requested output directory.
    @param cwd Repository cwd used for containment checks.
    """
    # Chainguard DAG jobs exchange artifacts under the checkout (for example
    # `.agent-boundary-plan/`). Only rewrite paths for AB_LOCAL simulations.
    if os.environ.get('AB_LOCAL') != '1':
        return requested
    req = os.path.abspath(requested)
    root = os.path.abspath(cwd or os.getcwd())
    if req == root or req.startswith(root + os.sep):
        digest = hashlib.sha256(req.encode('utf-8')).hexdigest()[:16]
        redirected = os.path.join(
            '/var/tmp',
            'agent-boundary-out',
            'redirected',
            digest,
            os.path.basename(req.rstrip(os.sep)) or 'out',
        )
        print(
            f'::warning::Output path {req} is inside the repository; redirecting to {redirected}',
            flush=True,
        )
        return redirected
    return req


def cmd_plan(args: argparse.Namespace) -> int:
    """
    @brief Run Layer 1 and write the plan artifact.
    @param args Parsed CLI arguments.
    """
    out_dir = _safe_out_dir(args.out, cwd=args.cwd)
    fixture_base = args.fixture_base
    fixture_head = args.fixture_head
    standalone = args.standalone

    if fixture_base and fixture_head:
        result = plan.build_plan(
            base_sha='0' * 40,
            merge_sha='1' * 40,
            out_dir=out_dir,
            fixture_base=fixture_base,
            fixture_head=fixture_head,
            standalone=standalone,
        )
    else:
        try:
            base_sha = gitutil.resolve_base_revision()
        except ValueError as exc:
            print(f'::error::{exc}', flush=True)
            return 1
        merge_sha = gitutil.head_sha(cwd=args.cwd)
        if base_sha is None:
            # On Chainguard / CI PR runs, a missing base must fail closed (spec 3.6).
            if os.environ.get('CHAINGUARD_CHECK_NAME') or os.environ.get('GITHUB_ACTIONS'):
                print('::error::Missing CHAINGUARD_BASE_REVISION on a PR run; fail closed.', flush=True)
                return 1
            # Manual inventory mode for local Workspaces-style runs only.
            print('::warning::Agent-Boundary manual run without base revision; PR diff did not run.', flush=True)
            result = plan.build_plan(
                base_sha=merge_sha,
                merge_sha=merge_sha,
                out_dir=out_dir,
                cwd=args.cwd,
                standalone=True,
            )
            result['mode'] = 'manual-inventory'
            with open(os.path.join(out_dir, 'plan.json'), 'w', encoding='utf-8') as handle:
                json.dump(result, handle, sort_keys=True, indent=2)
            return 0
        result = plan.build_plan(
            base_sha=base_sha,
            merge_sha=merge_sha,
            out_dir=out_dir,
            cwd=args.cwd,
            standalone=standalone,
        )

    if standalone:
        print('::notice::Workspaces run-ci: dynamic detonation skipped; open a PR for full check.', flush=True)
        blocking = [f for f in result.get('static_findings') or [] if f.get('blocking')]
        if blocking:
            for finding in blocking:
                print(
                    f"::error file={finding.get('file')},line={finding.get('line') or 1}::{finding.get('message')}",
                    flush=True,
                )
            return 1
        return 0

    # In PR DAG mode plan always exits 0 so downstream checks run.
    print(f'AGENT_BOUNDARY_PLAN {result.get("plan_sha256")} targets={len(result.get("targets") or [])}', flush=True)
    return 0


def cmd_detonate(args: argparse.Namespace) -> int:
    """
    @brief Run Layer 2 for one side.
    @param args Parsed CLI arguments.
    """
    plan_path = args.plan
    with open(plan_path, encoding='utf-8') as handle:
        plan_obj = json.load(handle)
    fixture_root = args.fixture_root
    out_dir = _safe_out_dir(args.out, cwd=args.cwd)
    detonate.detonate_side(
        side=args.side,
        plan=plan_obj,
        out_dir=out_dir,
        cwd=args.cwd,
        fixture_root=fixture_root,
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """
    @brief Diff traces and emit the Fix Card.
    @param args Parsed CLI arguments.
    """
    try:
        out_dir = _safe_out_dir(args.out)
        _result, code = verify.verify_from_paths(
            args.plan,
            args.base,
            args.head,
            out_dir=out_dir,
        )
        return code
    except BaseException as exc:
        message = str(exc)
        if 'plan_sha256' in message:
            print(
                '::error::Manual run needs matching plan/base/head artifacts from the same plan; '
                'plan_sha256 mismatch usually means a manual inventory plan was mixed with '
                'detonate traces, or CHAINGUARD_BASE_REVISION / Base artifacts were omitted.',
                flush=True,
            )
        print(f'::error::agent-boundary-verify failed: {exc}', flush=True)
        traceback.print_exc()
        return 1


def cmd_fixture(args: argparse.Namespace) -> int:
    """
    @brief Run full plan+detonate+verify against a fixture pair (local tests).
    @param args Parsed CLI arguments.
    """
    os.environ['AB_LOCAL'] = '1'
    # Keep runtime outputs out of the working tree so `git add -A` cannot pick them up.
    if args.out:
        out = _safe_out_dir(args.out)
    else:
        safe = re.sub(r'[^A-Za-z0-9._-]+', '-', os.path.abspath(args.fixture)).strip('-')
        out = os.path.join('/var/tmp', 'agent-boundary-out', safe)
    plan_dir = os.path.join(out, 'plan')
    base_dir = os.path.join(out, 'base')
    head_dir = os.path.join(out, 'head')
    for path in (plan_dir, base_dir, head_dir):
        os.makedirs(path, exist_ok=True)

    base_root = os.path.join(args.fixture, 'base')
    head_root = os.path.join(args.fixture, 'head')
    plan_obj = plan.build_plan(
        base_sha='0' * 40,
        merge_sha='1' * 40,
        out_dir=plan_dir,
        fixture_base=base_root,
        fixture_head=head_root,
    )
    # Ensure base_target_ids drives skip logic; detonations use fixture roots.
    detonate.detonate_side('base', plan_obj, base_dir, fixture_root=base_root)
    detonate.detonate_side('head', plan_obj, head_dir, fixture_root=head_root)
    result, code = verify.verify_from_paths(
        os.path.join(plan_dir, 'plan.json'),
        os.path.join(base_dir, 'trace.json'),
        os.path.join(head_dir, 'trace.json'),
        out_dir=os.path.join(out, 'verify'),
    )
    expected = args.expect
    if expected:
        if expected == 'fail' and code != 1:
            print(f'EXPECTED fail but exit={code} result={result.get("result")}', file=sys.stderr)
            return 2
        if expected == 'pass' and code != 0:
            print(f'EXPECTED pass but exit={code} result={result.get("result")}', file=sys.stderr)
            return 2
        if expected == 'warn':
            if code != 0 or result.get('warning_count', 0) < 1:
                print(
                    f'EXPECTED warn but exit={code} warnings={result.get("warning_count")}',
                    file=sys.stderr,
                )
                return 2
    print(json.dumps({
        'fixture': args.fixture,
        'result': result.get('result'),
        'blocking': result.get('blocking_count'),
        'warnings': result.get('warning_count'),
        'rules': [f.get('rule_id') for f in result.get('findings') or []],
        'exit': code,
    }, sort_keys=True))
    if not expected:
        # Without --expect, surface the verify exit code so pass-or-warn
        # harnesses fail on blocking findings (warn still exits 0).
        return int(code)
    return 0 if (
        (expected == 'fail' and code == 1)
        or (expected == 'pass' and code == 0 and result.get('warning_count', 0) == 0)
        or (expected == 'warn' and code == 0 and result.get('warning_count', 0) >= 1)
    ) else 2


def cmd_baseline(args: argparse.Namespace) -> int:
    """
    @brief Detonate existing agent surfaces once after install (empty base vs HEAD).
    @param args Parsed CLI arguments.
    """
    import shutil
    import subprocess
    import tempfile

    os.environ['AB_LOCAL'] = '1'
    cwd = os.path.abspath(args.cwd or os.getcwd())
    out = _safe_out_dir(args.out or '/var/tmp/agent-boundary-out/baseline', cwd=cwd)
    plan_dir = os.path.join(out, 'plan')
    base_dir = os.path.join(out, 'base')
    head_dir = os.path.join(out, 'head')
    for path in (plan_dir, base_dir, head_dir):
        os.makedirs(path, exist_ok=True)

    empty = tempfile.mkdtemp(prefix='ab-baseline-empty-', dir='/var/tmp')
    head_root = tempfile.mkdtemp(prefix='ab-baseline-head-', dir='/var/tmp')
    try:
        # Snapshot HEAD (or the working tree) into an isolated head fixture.
        if os.path.isdir(os.path.join(cwd, '.git')):
            archive = subprocess.run(
                ['git', 'archive', 'HEAD'],
                cwd=cwd,
                check=True,
                capture_output=True,
            )
            subprocess.run(['tar', '-x', '-C', head_root], input=archive.stdout, check=True)
        else:
            # Fall back to copying tracked agent-looking paths only when not a git repo.
            for name in (
                '.claude', '.cursor', '.vscode', '.gemini', '.mcp.json',
                'scripts', 'mcp_server', 'hooks', 'tools',
            ):
                src = os.path.join(cwd, name)
                if os.path.exists(src):
                    dest = os.path.join(head_root, name)
                    if os.path.isdir(src):
                        shutil.copytree(src, dest, dirs_exist_ok=True)
                    else:
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        shutil.copy2(src, dest)

        plan_obj = plan.build_plan(
            base_sha='0' * 40,
            merge_sha='1' * 40,
            out_dir=plan_dir,
            fixture_base=empty,
            fixture_head=head_root,
        )
        detonate.detonate_side('base', plan_obj, base_dir, fixture_root=empty)
        detonate.detonate_side('head', plan_obj, head_dir, fixture_root=head_root)
        result, code = verify.verify_from_paths(
            os.path.join(plan_dir, 'plan.json'),
            os.path.join(base_dir, 'trace.json'),
            os.path.join(head_dir, 'trace.json'),
            out_dir=os.path.join(out, 'verify'),
        )
        print(json.dumps({
            'baseline': True,
            'result': result.get('result'),
            'blocking': result.get('blocking_count'),
            'warnings': result.get('warning_count'),
            'out': out,
            'exit': code,
        }, sort_keys=True))
        return int(code)
    finally:
        shutil.rmtree(empty, ignore_errors=True)
        shutil.rmtree(head_root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    """
    @brief Construct the top-level argument parser.
    """
    parser = argparse.ArgumentParser(prog='agent_boundary')
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_plan = sub.add_parser('plan')
    p_plan.add_argument(
        '--out',
        default='/var/tmp/agent-boundary-out/plan' if os.environ.get('AB_LOCAL') == '1' else '.agent-boundary-plan',
    )
    p_plan.add_argument('--cwd', default=None)
    p_plan.add_argument('--fixture-base', default=None)
    p_plan.add_argument('--fixture-head', default=None)
    p_plan.add_argument('--standalone', action='store_true')
    p_plan.set_defaults(func=cmd_plan)

    p_det = sub.add_parser('detonate')
    p_det.add_argument('--side', choices=('base', 'head'), required=True)
    p_det.add_argument('--plan', required=True)
    p_det.add_argument('--out', required=True)
    p_det.add_argument('--cwd', default=None)
    p_det.add_argument('--fixture-root', default=None)
    p_det.set_defaults(func=cmd_detonate)

    p_ver = sub.add_parser('verify')
    p_ver.add_argument('--plan', required=True)
    p_ver.add_argument('--base', required=True)
    p_ver.add_argument('--head', required=True)
    p_ver.add_argument(
        '--out',
        default='/var/tmp/agent-boundary-out/verify' if os.environ.get('AB_LOCAL') == '1' else '.agent-boundary-verify',
    )
    p_ver.set_defaults(func=cmd_verify)

    p_fix = sub.add_parser('fixture')
    p_fix.add_argument('fixture')
    p_fix.add_argument('--out', default=None)
    p_fix.add_argument('--expect', choices=('pass', 'fail', 'warn'), default=None)
    p_fix.set_defaults(func=cmd_fixture)

    p_base = sub.add_parser('baseline', help='Detonate existing agent surfaces once after install')
    p_base.add_argument('--cwd', default=None)
    p_base.add_argument('--out', default='/var/tmp/agent-boundary-out/baseline')
    p_base.set_defaults(func=cmd_baseline)
    return parser


def main(argv: Optional[list] = None) -> int:
    """
    @brief CLI main.
    @param argv Optional argument vector.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == '__main__':
    sys.exit(main())
