# Agent-Boundary

**Track 2 entry for Checkmate: The Chainguard Checks Hackathon**  
Author: Olly McBride ([OlsOls4](https://github.com/OlsOls4)), solo, UK · Licence: Apache-2.0 · Spend: £0

> Traces every coding-agent config and reachable script in a pull request, then runs changed hooks and local MCP servers from Base and HEAD in separate offline Chainguard microVMs with fake canary secrets, blocking newly introduced risky behaviour.

## Problem

AI coding agents (Claude Code, Cursor, Codex, Copilot MCP, Gemini CLI) load hooks and local MCP servers from the repository. A one-line PR can add an auto-hook that quietly reads cloud credentials and phones home. Static scanners often miss runtime-assembled leaks. Maintainers need a **zero-credential, offline, Base-vs-HEAD** gate that fails closed.

## What it does (30 seconds)

On every PR, Agent-Boundary runs a 4-microVM DAG:

```text
agent-boundary-plan
        │
        ├──────────────► agent-boundary-detonate-base ──┐
        │                                               ├──► agent-boundary-verify
        └──────────────► agent-boundary-detonate-head ──┘
```

1. **Layer 1 (plan):** Build a transitive capability graph across Claude Code / Cursor / VS Code MCP configs, hooks, and reachable scripts (JSONC-aware). Diff Base vs HEAD.
2. **Layer 2 (detonate):** In two offline microVMs, materialize targets from Git blobs, drop to `uid=65534`, plant fake canaries, sink HTTP/HTTPS via a local proxy with ephemeral CA TLS inspection, watch with `strace`/`inotify`, and live-diff MCP `tools/list`.
3. **Verify:** Emit native GitHub annotations, a Fix Card (`::sandbox-summary::`), and coding-agent JSON `schema_version: "1.3"`. Exit non-zero on blocking findings.

## 5-minute quickstart (any repo)

**Prerequisite:** the repository is connected to Chainguard Checks.

1. **Install (single file):** copy `.chainguard/ci.yaml` from this repository. It embeds the full Agent-Boundary package, so adopters do not need sibling files under `.chainguard/`.

```bash
mkdir -p .chainguard
curl -fsSL https://raw.githubusercontent.com/OlsOls4/agent-boundary-probe/agent-boundary-v1/.chainguard/ci.yaml \
  -o .chainguard/ci.yaml
```

2. **Merge the installation PR first.** Agent-Boundary should pass quietly with an inventory notice when only the check is added.
3. **Prove a red failure:** copy `examples/demo-fail/` into a follow-up PR (hook + runtime-assembled HTTPS canary leak). Layer 1 stays clean; Layer 2 blocks with `AB-DYN-CANARY` / `AB-DYN-EGRESS`.
4. **Prove green:** replace the hook with `examples/demo-fix/scripts/format-check.sh` and push.

Local self-test (no Chainguard):

```bash
make test
```

## How it works

```text
                    ┌─────────────────────────────┐
   PR test-merge ─► │ Layer 1: capability graph   │
                    │ Claude/Cursor/VS Code MCP   │
                    │ hooks, JSONC, reachability  │
                    └─────────────┬───────────────┘
                                  │ plan.json (≤10 targets)
               ┌──────────────────┴──────────────────┐
               ▼                                     ▼
     Base canary-box VM                    HEAD canary-box VM
     uid=65534 + fake secrets              uid=65534 + fake secrets
     loopback proxy + TLS CA               loopback proxy + TLS CA
     MCP tools/list                        MCP tools/list
               └──────────────────┬──────────────────┘
                                  ▼
                         verify + Fix Card
                         annotations + JSON 1.3
```

Proven harness patterns from the live probe (63/63 on real Chainguard microVMs, 2026-12-28): `uid=65534` detonation, local `127.0.0.1` proxy with local-CA TLS inspection, `NODE_USE_ENV_PROXY=1`, plain HTTP inside CONNECT, `setsid` cleanup, `::error`/`::warning`/`::notice`, and `::sandbox-summary::`.

## What it catches vs what it does not

| Catches | Does not claim |
|---|---|
| New auto-hooks that leak fake canaries over HTTP/HTTPS (and encoded stdout) | That a target is "proven safe" |
| New outbound CONNECT/HTTP/TCP and DNS attempts (proxy + root `strace`) | Visibility into clients that pin certs / bypass proxies (CONNECT host:port still recorded) |
| MCP `tools/list` hidden Unicode / suspicious instructions | Coverage of MCP `tools/call` |
| Unpinned `npx -y` / `uvx` MCP packages, stealth Unicode, weakened deny rules | Detection of calendar/CI logic bombs that stay dormant inside the 5s wall clock |
| Persistence into `.git/hooks`, profiles, autostart, or canary tamper/staging | Host-side egress emptiness as proof of no network attempt |

## Honest limitations

- Default guest has **no seccomp filter**; containment relies on the offline microVM, network policy, and the unprivileged user.
- Direct raw sockets and DNS lookups that ignore proxy vars are contained by the offline VM; root `strace` records `connect`/`send`/`sendto` (and canary bytes in those traces), and `inotify` records canary file access.
- Logic bombs keyed on future dates or CI-only env vars can stay dormant in the 5-second detonation window; that limit is intentional and documented.
- The detonation environment still exposes ordinary proxy variables (`HTTP_PROXY` / `HTTPS_PROXY`) for TLS inspection. Obvious harness markers such as `AB_GATE_FD` and `ab-home-*` HOME paths are not used.
- Canaries use documented fake prefixes (`ghp_00abndry`, `sk-abndry`, `AKIAABNDRY`, `abndry/aws/`, and related) rather than live cloud credentials.
- Codex / Skills / Copilot instruction surfaces are post-core (parsers are ready; rules expand after core stays green live).
- Chainguard reads `.chainguard/` from the PR test-merge; protect it with CODEOWNERS + required review when you can.

## Repository layout

| Path | Purpose |
|---|---|
| `.chainguard/ci.yaml` | **Copy-pasteable Check** (embedded package; regenerate with `make ci-yaml`) |
| `agent_boundary/` | Source of truth for Layer 1 + Layer 2 + verify |
| `fixtures/` | Shipped fixtures plus `fixtures/adv/` adversarial / false-positive cases |
| `examples/demo-fail/`, `examples/demo-fix/` | Judge demo snippets |
| `docs/probe/` | Live probe workflow + results (reference only; not the product Check) |
| `scripts/test.sh` | Local fixture-mode runner |
| `scripts/git_e2e.sh` | Git-mode end-to-end runner (fresh repos + real plan/detonate/verify) |

## Development

```bash
make test       # local fixtures + AST parse (+ adversarial set)
make ci-yaml    # rebuild single-file Check from agent_boundary/
make validate   # YAML + embedded Python AST (+ chainctl if installed)
make git-e2e    # git-backed DAG simulation on shipped + adversarial fixtures
```

Install `chainctl` (no auth needed for validate):

```bash
curl -fsSL -o /tmp/chainctl https://dl.enforce.dev/chainctl/latest/chainctl_linux_x86_64
chmod +x /tmp/chainctl
/tmp/chainctl checks validate .
# expected: ok: the document lowers
```

## Prior art

Credited honestly: CapyGuard, DebugProof, rulesentry, Cisco Skill/MCP Scanner, NVIDIA SkillSpector. Agent-Boundary is an automatic, zero-credential, differential PR gate combining transitive static reachability with Base-vs-HEAD offline microVM detonation.

## Live Checks note for this draft PR

This draft PR adds Agent-Boundary itself. Expect the four checks to run automatically on the PR. With no root-level agent configs changed, the intended result is a quiet pass (installation / nothing-to-check). Fixture trees under `fixtures/` are not treated as live agent entry points. A planted red demo belongs in a separate PR during hackathon week (27 to 31 Jan 2027), not as a "best save" merge to `main` now.
