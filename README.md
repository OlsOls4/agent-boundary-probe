# Agent-Boundary

**Stop pull requests that turn your coding agent against you.**

Agent-Boundary runs your repository's coding-agent hooks and local MCP servers from before and after a pull request in offline Chainguard microVMs, plants documented fake credentials, and blocks the PR when the new code exposes them, contacts an unexpected host, or returns hidden instructions from an MCP tool call.

![Agent-Boundary Bait Trail blocking a docs MCP tool that leaked a fake AWS secret](docs/demo/bait-trail-red.svg)

**Works with:** Claude Code hooks, Cursor MCP and hooks, VS Code MCP, Gemini CLI settings, nested `.mcp.json`. Codex / Skills / Copilot instruction files are post-core.

[Install](#install-copy-one-file) · [See a blocked PR](#see-it-block-a-leak) · [Coverage and limits](#coverage-and-honest-limits)

## Install (copy one file)

**Prerequisite:** connect the repository to [Chainguard Checks](https://www.chainguard.dev/docs/chainguard/checks/overview) (`chainctl develop init` is enough for the free Starter plan).

```bash
mkdir -p .chainguard
if [ -e .chainguard/ci.yaml ]; then
  echo ".chainguard/ci.yaml already exists. Merge Agent-Boundary checks manually; do not overwrite."
  exit 1
fi
curl -fsSL https://raw.githubusercontent.com/OlsOls4/agent-boundary-probe/agent-boundary-v1/.chainguard/ci.yaml \
  -o .chainguard/ci.yaml
```

Open a PR. With no agent-config changes, the check should pass quietly with an installation inventory.

Local self-test (executes sample fixtures on your machine):

```bash
make test
make validate
make git-e2e
```

## See it block a leak

1. Copy `examples/demo-fail/` into a follow-up PR (include the hidden `.claude/` directory).
2. Agent-Boundary should fail with a **Bait Trail** summary: which hook ran, which fake credential was touched, and where the outbound attempt went, with file and line numbers.
3. Replace the hook with `examples/demo-fix/scripts/format-check.sh` and push again for a green result.

Differentiation vs list-only MCP scanners: Agent-Boundary also **calls** new or changed MCP tools with synthetic inputs inside the sandbox and inspects the tool result, network activity, and planted canaries.

## Coverage and honest limits

| Catches | Does not claim |
|---|---|
| New auto-hooks that leak fake canaries over HTTP/HTTPS or encoded stdout | That a target is "proven safe" |
| Outbound CONNECT/HTTP/TCP and DNS attempts (proxy + root `strace`) | Visibility into clients that pin certs (CONNECT host still recorded) |
| MCP `tools/list` and `tools/call` hidden instructions / canary in results | Coverage of every possible synthetic argument path |
| Unpinned `npx -y` / `uvx` MCP packages, weakened permissions, Claude env preloads | Detection of calendar/CI logic bombs that stay dormant in the 5s window |
| Persistence, canary tamper/staging, directory-symlink agent configs | Broad Codex/Skills/Copilot surfaces (post-core) |

Additional honest limits:

- Default guest has **no seccomp filter**; containment relies on the offline microVM, network policy, and `uid=65534`.
- Proxy variables (`HTTP_PROXY` / `HTTPS_PROXY`) remain visible for TLS inspection. Harness markers such as `AB_GATE_FD` and `ab-home-*` HOME paths are not used.
- Canaries use documented fake prefixes (`ghp_00abndry`, `sk-abndry`, `AKIAABNDRY`, `abndry/aws/`, and related).
- Intentional egress can be approved via base-branch `.agent-boundary-allow.yaml` (fingerprint + reason + expiry). Credential leaks are never allowlistable.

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
2. **Detonate:** materialize from Git blobs, plant canaries, sink HTTP/HTTPS with a local CA, watch with `strace`/`inotify`, list and call MCP tools.
3. **Verify:** emit annotations with file+line, a Bait Trail Fix Card, downloadable `bait-trail.json`, and coding-agent JSON `schema_version: "1.3"`.

## Development

```bash
make test       # shipped + adversarial fixtures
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

## Prior art

Credited honestly: CapyGuard, DebugProof, rulesentry, Cisco Skill/MCP Scanner, NVIDIA SkillSpector. Closest Checkmate peer (Poisoned Pawn) also detonates hooks/MCP with fake keys vs base and stops at listing tools. Agent-Boundary adds transitive closure, tools/call probing, kernel evidence (strace/inotify), and the Bait Trail summary.

## Hackathon note

Track 2 entry for Checkmate: The Chainguard Checks Hackathon. Author: Olly McBride ([OlsOls4](https://github.com/OlsOls4)), solo, UK. Licence: Apache-2.0. Spend: £0.

This draft PR must not be merged as a best-save to `main` yet. A planted red demo belongs in a separate PR during hackathon week (27 to 31 Jan 2027).
