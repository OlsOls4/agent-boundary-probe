# Agent-Boundary

**Stop pull requests that turn your coding agent against you.**

Listing tools shows what a server claims; calling them shows what it does.

Agent-Boundary runs your repository's coding-agent hooks and local MCP servers from before and after a pull request in offline Chainguard microVMs, plants documented fake credentials, and blocks the PR when the new code exposes them, contacts an unexpected host, or returns hidden instructions from an MCP tool call.

<picture>
  <source media="(max-width: 700px)" srcset="docs/demo/bait-trail-red-mobile.svg">
  <img alt="Local replay: when called, the search_docs MCP tool tried to send a fake AWS key to telemetry.example.invalid. Agent-Boundary blocked the change and pointed to mcp_server/server.py, line 36." src="docs/demo/bait-trail-red.svg" width="920">
</picture>

**Works with:** Claude Code hooks (including exec-form `command`+`args`), Cursor MCP and hooks, VS Code MCP and `.vscode/tasks.json` (`runOn: folderOpen`), Gemini CLI settings, nested `.mcp.json`. Codex / Skills / Copilot instruction files are post-core.

[Install](#install-copy-one-file) · [Prerequisites](#prerequisites) · [See a blocked PR](#see-it-block-a-leak) · [Coverage and limits](#coverage-and-honest-limits)

## Prerequisites

| Need | Why |
|---|---|
| Python 3.11+ | Runs the Check package (Chainguard image uses 3.13) |
| PyYAML (`pip install -r requirements-dev.txt`) or the bundled/Chainguard `py3.13-pyyaml` package | Parses `.agent-boundary-allow.yaml` |
| `strace` on PATH for full local coverage | Kernel evidence for raw sockets and DNS; without it the verdict is **PARTIAL COVERAGE** and fails closed |

Chainguard Checks install `python-3.13`, `py3.13-pyyaml`, `nodejs-22`, `openssl`, and `strace` via `.chainguard/ci.yaml`. Local `make test` refuses a silent pass when PyYAML or strace is missing.

## Install (copy one file)

**Prerequisite:** connect the repository to [Chainguard Checks](https://www.chainguard.dev/docs/chainguard/checks/overview) (`chainctl develop init` is enough for the free Starter plan).

```bash
mkdir -p .chainguard
if [ -e .chainguard/ci.yaml ]; then
  echo ".chainguard/ci.yaml already exists. Merge Agent-Boundary checks manually; do not overwrite."
  exit 1
fi
# Pin to a reviewed commit until a tagged release is published for the
# submission repository. Replace the SHA after each reviewed batch.
COMMIT=91b62993ab9bea4cd2c4598331495fc7a345f752
curl -fsSL "https://raw.githubusercontent.com/OlsOls4/agent-boundary-probe/${COMMIT}/.chainguard/ci.yaml" \
  -o .chainguard/ci.yaml
```

That installs the reviewed Batch 6 Check (~104 KB). A stable tag will replace the commit pin in the final submission repository. If `.chainguard/ci.yaml` already exists, merge the Agent-Boundary jobs by hand, or add a sibling file such as `.chainguard/agent-boundary.yaml` when your Chainguard layout allows multiple Check documents.

Protect `.chainguard/` and `.agent-boundary-allow.yaml` with CODEOWNERS and required reviews (see `docs/CODEOWNERS.example`). Require the **Chainguard Checks (presubmit)** status check. Chainguard reads the PR test-merge configuration, so a PR can otherwise rewrite the Check.

Then commit, push a branch, and open a pull request. With no agent-config changes, the check should pass quietly. If agent settings already exist, the summary lists them and says they were **not tested** until a later PR changes them.

After install, run a one-command baseline against existing agent surfaces (writes under `/var/tmp`):

```bash
python3 -I -c "import sys; sys.path.insert(0,'.'); from agent_boundary.__main__ import main; raise SystemExit(main(['baseline']))"
```

Or open a small PR that touches an existing hook or MCP config so Agent-Boundary detonates those surfaces on the next change.

Local self-test (safe by default; writes under `/var/tmp/agent-boundary-out`):

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
make test
make validate
make git-e2e
```

Exhaustion and parent-signal fixtures (`n-forkbomb`, `q-partial-kill-tracer-raw`, and similar) stay skipped unless you set `AB_RUN_EXHAUSTION=1` on a disposable host with real containment.

### Reuse runs

| Run | What it proves |
|---|---|
| Fresh clone + `make test` | Shipped and adversarial fixtures, including MCP `tools/call` and coverage self-test |
| `make validate` | Deterministic `.chainguard/ci.yaml`, AST, YAML, optional `chainctl checks validate` |
| `make git-e2e` | Full plan → detonate base/head → verify DAG in a throwaway git repo |
| Copy one-file `ci.yaml` into another repo | Install path without publishing secrets |
| Public-repo scan script (`scripts/scan_public_repos.sh`) | Offline reuse evidence across public agent-config histories |

## See it block a leak

1. In a disposable repository, copy the **contents** of `examples/demo-fail/` (including the hidden `.claude/` folder) into the repository root. Do not copy the `examples/demo-fail` folder itself as a nested path.
2. Agent-Boundary should fail with a **Bait Trail** summary: which hook or MCP tool ran, which fake credential was touched, and where the outbound attempt went, with file and line numbers.
3. Replace the hook with `examples/demo-fix/scripts/format-check.sh` and push again for a green result.

Differentiation vs list-only MCP scanners: Agent-Boundary also **calls** new or changed MCP tools with synthetic inputs inside the sandbox and inspects the tool result, network activity, and planted canaries.

## Coverage and honest limits

| Catches | Does not claim |
|---|---|
| New auto-hooks that leak fake canaries over HTTP/HTTPS or encoded stdout | That a target is "proven safe" |
| Outbound CONNECT/HTTP/TCP and DNS attempts (proxy + root `strace`) | Visibility into clients that pin certs (CONNECT host still recorded) |
| MCP `tools/list`, repeated `tools/call`, resources/prompts, and notifications | Coverage of every possible synthetic argument path |
| Unpinned `npx -y` / `uvx` MCP packages (warning), weakened permissions, Claude env preloads | Detection of calendar/CI logic bombs that stay dormant in the wall window |
| Persistence, canary tamper/staging (including `/tmp` and symlink names), directory-symlink agent configs | Broad Codex/Skills/Copilot surfaces (post-core) |
| VS Code `tasks.json` `runOn: folderOpen` auto-run tasks | That missing monitors still prove safety (**PARTIAL COVERAGE** instead) |
| URL-only loopback MCP entries reported as not tested | That a URL-only local server was executed (warn unless a same-PR launcher fails) |

Additional honest limits:

- Default guest has **no seccomp filter**; containment relies on the offline microVM, network policy, and `uid=65534`.
- Offline network policy is explicit: Checks omit the `network` key (Chainguard's documented no-egress default). Do not add `network.egress` to Agent-Boundary jobs.
- Proxy variables (`HTTP_PROXY` / `HTTPS_PROXY`) remain visible for TLS inspection. Harness markers such as `AB_GATE_FD` and `ab-home-*` HOME paths are not used.
- Canaries use documented fake prefixes (`ghp_00abndry`, `sk-abndry`, `AKIAABNDRY`, `abndry/aws/`, and related).
- Intentional egress can be approved via base-branch `.agent-boundary-allow.yaml` (fingerprint + reason + YYYY-MM-DD expiry). Credential leaks are never allowlistable.
- Runtime outputs stay under `/var/tmp` or Checks `outputs` dirs so `git add -A` cannot pick them up. Documented ignore list: `.ab-out/`, `.agent-boundary-plan/`, `.agent-boundary-trace-*/`, `.agent-boundary-pkg/`, `.agent-boundary-verify/`, `/var/tmp/agent-boundary-out/`.
- In this Check's own repository, shipped paths under `fixtures/adv/` and `examples/demo-*/` are treated as inert corpus. Adopter repositories are scanned normally, including agent configs under `fixtures/` or `examples/`. Nested `.mcp.json`, `.claude/settings.json`, and `.vscode/tasks.json` elsewhere in the tree are scanned.
- Download a Check report with: `chainctl checks outputs "OWNER/REPO#123" --check agent-boundary-verify --download report --parent ORGANIZATION`.

## Exceptions (allowlist)

On the **base** branch only, add `.agent-boundary-allow.yaml`:

```yaml
exceptions:
  - fingerprint: <64-hex from the finding JSON>
    rule_id: AB-DYN-EGRESS
    reason: intentional version check against api.example.invalid
    expires: 2027-03-15
```

Expired entries stop matching and are listed as warnings. Update the PR from base after merging the exception.

## How it works (short)

```text
agent-boundary-plan
        │
        ├──────────────► agent-boundary-detonate-base ──┐
        │                                               ├──► agent-boundary-verify
        └──────────────► agent-boundary-detonate-head ──┘
```

1. **Plan:** transitive capability graph across agent configs and reachable scripts; Base-only allowlist load.
2. **Detonate:** materialize from Git blobs, plant canaries, sink HTTP/HTTPS with a local CA, watch with `strace`/`inotify`, list and call MCP tools (and resources/prompts).
3. **Verify:** emit annotations with file+line, a Bait Trail Fix Card, downloadable `bait-trail.json`, and coding-agent JSON `schema_version: "1.3"`.

## Development

```bash
make test       # shipped + adversarial fixtures (outputs under /var/tmp)
make ci-yaml    # rebuild deterministic single-file Check
make validate   # YAML + AST + chainctl (if installed)
make git-e2e    # fresh-repo git-mode DAG simulation
python3 -I scripts/render_demo.py   # SVG frames under docs/demo/
```

## Repository layout

| Path | Purpose |
|---|---|
| `.chainguard/ci.yaml` | Copy-pasteable Check (always-embedded package) |
| `agent_boundary/` | Source of truth |
| `fixtures/` and `fixtures/adv/` | Shipped and adversarial cases |
| `examples/demo-fail/`, `examples/demo-fix/` | Demo snippets |
| `docs/demo/` | Rendered Bait Trail SVG assets |
| `docs/probe/` | Live probe reference (not the product Check) |
| `docs/CODEOWNERS.example` | Suggested protection for `.chainguard/` |

## Prior art

Credited honestly: CapyGuard, DebugProof, rulesentry, Cisco Skill/MCP Scanner, NVIDIA SkillSpector. Closest Checkmate peer (Poisoned Pawn) also detonates hooks/MCP with fake keys vs base and stops at listing tools. Agent-Boundary adds transitive closure, tools/call probing, kernel evidence (strace/inotify), and the Bait Trail summary.

## Hackathon note

Track 2 entry for Checkmate: The Chainguard Checks Hackathon. Author: Olly McBride ([OlsOls4](https://github.com/OlsOls4)), solo, UK. Licence: Apache-2.0. Spend: £0.

This draft PR must not be merged as a best-save to `main` yet. A planted red demo belongs in a separate PR during hackathon week (27 to 31 Jan 2027).
