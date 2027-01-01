# Agent-Boundary v4: Static + Canary-Box MicroVM PR Check

**Track:** Track 2, Keep Your Agent in Check (Checkmate: The Chainguard Checks Hackathon, Jan 28-31, 2027)
**Entrant:** Olly McBride (solo, UK, £0 spend)
**One-sentence pitch:** Agent-Boundary traces every coding-agent config and reachable script in a pull request, then runs changed hooks and local MCP servers from Base and HEAD in separate offline Chainguard microVMs with fake canary secrets, blocking newly introduced risky behaviour.
**Date:** 28 December 2026 (Europe/London)

**Live probe status (2026-12-28):** Probe v2 ran automatically for [PR #1](https://github.com/OlsOls4/agent-boundary-probe/pull/1), run `b22a16d0-68b6-49b8-945a-d46ff03c4ea3`. All four checks and all 63 test executions passed in 25.834 seconds, including Python and Node HTTPS/TLS inspection, tracing, inotify, and direct egress containment. GitHub published the check runs, all three annotation levels, and the summary. The first probe, `32e564f2-ff9d-4d41-99e0-5b13e48c008f`, passed in 20.936 seconds but left some tests incomplete. See **Empirical Chainguard Checks Probe v2 Results (2026-12-28)** at the end of this document.

---

## 1. Executive Summary & Round 3 Fixes

All four Round 3 Council panels (Judges, Red-Team Engineers, UX/DX, and Rival/Video/Blog) converged on a conditional GO for Agent-Boundary and identified exact specification defects to close before writing code. Version 4 resolves every one of them:

| Round 3 Finding (Panel) | v4 Resolution |
|---|---|
| Invalid `inputs`/`outputs` YAML syntax and overlapping `.agent-boundary-artifacts/` dir (Engineers) | Rewritten to Chainguard's documented mapping-of-named-directories `outputs` and list-of-`{path, from}` `inputs` with unique non-overlapping directories per producer. |
| `git archive` respects `.gitattributes` (`export-ignore`, `export-subst`) so Layer 1 and Layer 2 can inspect different bytes (Engineers) | Replaced `git archive` with direct Git-blob materialization (`git ls-tree -r -z` + `git cat-file --batch`) from the exact blobs Layer 1 parsed. |
| Missing/contradictory fail-closed rules for crashes, timeouts, missing deps, >10 targets, depth >5, `run-ci`, manual runs, and invalid base (Judges, Engineers, UX) | Added one strict Fail-Closed State Table (Section 3.6) covering every execution state and mode unambiguously. |
| Node omitted by default; JSONC breaks Cursor/VS Code `.mcp.json`; `RLIMIT_AS=512 MiB` breaks Node; `killpg` misses `setsid()` escapes (Judges, Engineers, UX) | Added `nodejs-22` by default (startup measured at 52 ms in the first live probe and 19 ms in Probe v2), strict JSONC parser, calibrated resource limits, and full `uid=65534` `/proc` process sweep after every target. |
| HTTPS `CONNECT` 503 contradicted claiming canary inspection on `:443`; overclaiming labels like `verified`, `complete`, `No canary access` (Judges, Engineers, Video) | Fixed proxy semantics: baseline reports `OUTBOUND_CONNECT_ATTEMPT` (host:port) honestly without claiming encrypted-body visibility; default ephemeral test-CA TLS inspection enabled after Probe v2, with metadata-only fallback when TLS is rejected. Replaced all overclaiming labels with observed-behaviour wording. |
| Noisy `AB-DYN-MCP-TOOL` blocking routine tool additions; leftover `AB-CI-WRITEALL` scope leak; missing allowlist fingerprint/snippet (Judges, UX, Video) | Dropped `AB-CI-WRITEALL`. Ordinary additive MCP tool changes are now **Warnings** (`AB-DYN-MCP-TOOL-ADDED`). Added full 64-hex canonical SHA-256 fingerprint formula, copy-ready exception snippets, and exact rerun steps. |
| Demo PR contradicted JSON `action: "stop"`; missing MCP retrieval path, patch format, `precondition_sha256`, and broken 2-attempt loop guard (Judges, UX) | Unified `schema_version: "1.3"` contract with unambiguous actions (`apply_patch`, `remove_added_behaviour`, `stop`, `report`), exact `checks_logs` markers, unified diff example, and reconciled 2-attempt budget. |
| Demo could be caught by Layer 1 alone; benchmark lacked targeted hook/MCP commits; missing 5-minute Judge Quickstart (Judges, UX, Video) | Centered demo on a three-way ablation where static scanners and Layer 1 stay 100% clean and only Layer 2 catches the leak. Added 5-Minute Judge Quickstart and targeted + held-out benchmark samples. |

**Solo delivery discipline:** Build and freeze a narrow core first (Claude Code hooks, shared/Cursor/VS Code MCP configs, Python/shell/Node scripts, core static rules, and dynamic canary/egress/MCP detonation). Add Codex, skills, and Make support only after the core passes live probes.

---

## 2. Architecture: Documented 4-MicroVM DAG & Portability

### 2.1 Chainguard Layout Support & Probe Gate #1

Agent-Boundary is designed with zero credentials, zero network egress (`What it can reach: None`), and zero sibling files required inside `.chainguard/`:

| Existing `.chainguard/` setup | Where to place Agent-Boundary | Installation mode detected? |
|---|---|---|
| No `.chainguard/` folder | `.chainguard/ci.yaml` | Yes |
| Existing `.chainguard/ci.yaml` | `.chainguard/agent-boundary.yaml` | Yes (plus content-signature fallback if renamed) |
| Existing `.chainguard/ci/` directory | `.chainguard/ci/agent-boundary.yaml` | Yes (plus content-signature fallback if renamed) |

- **Probe Gate #1 (Directory-layout environment inheritance):** The 2026-12-28 live probe confirmed that one top-level `environment` works for all four checks in a single-file `.chainguard/ci.yaml`; directory layouts were not tested. Chainguard docs specify top-level `environment` for single-file layouts, while directory-layout checks may inherit `env/default.yaml` or use a check-level inline `environment`. Probe Gate #1 tests whether one file works across all three layouts without inheriting adopter services/caches. If no single form covers both, we ship two auto-generated variants from one source script (`.chainguard/agent-boundary.yaml` for single-file repos and `.chainguard/ci/agent-boundary.yaml` for directory-layout repos) and state that plainly.
- **No resource overrides:** Leave `resources` unset in the shipped file so it never breaks adopters' custom `resources.yaml` or pins an unavailable class. Record `uname -m` in both detonation traces and flag any Base-vs-HEAD architecture mismatch. In the live probe, Chainguard selected the architecture itself (`ARCH_SELECTION_FLOATING`) and all four VMs landed on `aarch64`, each with 2 CPUs, 8 GiB memory, and 14 GiB disk. Keep every dependency and binary compatible with both `aarch64` and `x86_64`.
- **Optional merge queue & trial mode:** Document optional `trigger: [presubmit, merge_queue]` on all four checks (never assume `HEAD^2` exists outside PRs). For advisory trial mode, document setting `advisory: true` on **all four checks** (setting it only on `agent-boundary-verify` still allows upstream crashes to fail the PR).
- **Automatic PR execution:** Probe v2 confirmed that pushing to a PR automatically starts a blocking `presubmit` run and publishes GitHub check runs. Use automatic PR runs for the demo and keep manual `chainctl checks run` as an advisory fallback.
- **Single-source generation:** Generate `agent-boundary-detonate-base` and `agent-boundary-detonate-head` from one shared harness template during build so they can never drift. If inline script size threatens readability, document a commit-pinned public Git input as an optional alternative.

### 2.2 Valid 4-VM DAG Topology (Zero Overlapping Paths)

Chainguard requires `outputs` to be a mapping of output names (no `.` or `/`) to unique directories, and `inputs` to be a list of `{path, from: {check, output}}` entries with zero overlap between any input, output, or `.git`. Reserved workspace paths (`.agent-boundary-plan`, `.agent-boundary-trace-base`, `.agent-boundary-trace-head`, `.agent-boundary-in-*`) are documented in the README and excluded from tree scans.

```yaml
version: 1

environment:
  packages:
    - bash
    - coreutils
    - git          # pinned to tested stable Wolfi version before submission
    - python-3.13
    - py3.13-pyyaml
    - nodejs-22    # default JS/MCP runtime; non-root startup 19 ms in Probe v2
    - openssl      # default ephemeral test-CA TLS inspection
    - strace       # default root monitor for unprivileged targets

checks:
  agent-boundary-plan:
    description: "Layer 1: Base vs HEAD transitive agent capability graph and detonation plan"
    shell: bash
    timeout: 3m
    outputs:
      plan:
        path: .agent-boundary-plan
    script: |
      set -euo pipefail
      export TMPDIR=/var/tmp
      python3 -I - <<'PY'
      # Writes .agent-boundary-plan/plan.json and static-report.json.
      # In PR DAG mode: exits 0 so downstream checks run and verify renders one Fix Card.
      # In Workspaces run-ci standalone mode: prints static findings + loud notice that
      # dynamic detonation did not run, and exits non-zero on blocking static findings.
      PY

  agent-boundary-detonate-base:
    description: "Layer 2 (Base): Offline non-root canary-box detonation of Base hooks and local MCP servers"
    needs: [agent-boundary-plan]
    inputs:
      - path: .agent-boundary-in-plan
        from: { check: agent-boundary-plan, output: plan }
    outputs:
      trace:
        path: .agent-boundary-trace-base
    shell: bash
    timeout: 3m
    script: |
      set -euo pipefail
      export TMPDIR=/var/tmp
      python3 -I - --side base <<'PY'
      # Always writes .agent-boundary-trace-base/trace.json (status: "skipped" if targets == []).
      # Materializes Base targets directly from Git blobs (no git archive), runs each target
      # in an isolated uid=65534 sandbox with fresh canaries, sweeps all uid=65534 procs after exit.
      PY

  agent-boundary-detonate-head:
    description: "Layer 2 (HEAD): Offline non-root canary-box detonation of PR hooks and local MCP servers"
    needs: [agent-boundary-plan]
    inputs:
      - path: .agent-boundary-in-plan
        from: { check: agent-boundary-plan, output: plan }
    outputs:
      trace:
        path: .agent-boundary-trace-head
    shell: bash
    timeout: 3m
    script: |
      set -euo pipefail
      export TMPDIR=/var/tmp
      python3 -I - --side head <<'PY'
      # Generated from the identical harness source as detonate-base, targeting HEAD.
      PY

  agent-boundary-verify:
    description: "Diffs Base vs HEAD graphs and runtime traces; emits Fix Card and MCP JSON v1.3"
    needs: [agent-boundary-plan, agent-boundary-detonate-base, agent-boundary-detonate-head]
    inputs:
      - path: .agent-boundary-in-plan
        from: { check: agent-boundary-plan, output: plan }
      - path: .agent-boundary-in-base
        from: { check: agent-boundary-detonate-base, output: trace }
      - path: .agent-boundary-in-head
        from: { check: agent-boundary-detonate-head, output: trace }
    shell: bash
    timeout: 2m
    script: |
      set -euo pipefail
      export TMPDIR=/var/tmp
      python3 -I - <<'PY'
      # Validates schema, side, base_sha, merge_sha, plan_sha256, and exact 1-to-1 target match.
      # Applies base-only allowlist, renders mobile-friendly Fix Card + MCP JSON v1.3, exits 1 if blocked.
      PY
```

**Live confirmation (2026-12-28):** This exact `needs`, named-directory `outputs`, and list-based `inputs` structure transferred artifacts across all four VMs, mounted under `/work/`. Each consumer received the same artifact digest its producer recorded.

**Artifact integrity & validation:** Every trace artifact binds `schema_version`, `side`, `base_sha`, `merge_sha`, `plan_sha256`, and `uname_m`. When no targets are eligible, both detonation checks still write a valid `status: "skipped"` JSON file in under 1 second. `agent-boundary-verify` treats the HEAD trace as untrusted data (strict schema, enum, length, and UTF-8 validation; no raw child output or raw tool descriptions transferred) and fails closed if any artifact or planned target result is missing.

---

## 3. Layer 1: Static Transitive Capability Graph (Base vs HEAD)

### 3.1 Pure AI Coding-Agent Scope (100% Focused)

`AB-CI-WRITEALL` and all general GitHub workflow rules are **dropped**. Agent-Boundary focuses strictly on AI coding-agent surfaces:

| Priority | Agent / Surface | Entry-Point Paths | Parsed Capabilities |
|---|---|---|---|
| **Core v1** | Claude Code | `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/**`, `CLAUDE.md`, `**/CLAUDE.md` | Hooks (`PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Notification`, `Stop`, `SessionStart`), `permissions.allow`/`deny`, `sandbox`/`bypassPermissions`, referenced scripts, hidden Unicode |
| **Core v1** | Shared / Cursor / VS Code MCP | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` | Both `mcpServers` and VS Code `servers` keys; command, args, cwd, env, enabled state, hosted HTTPS URL, package pin exactness |
| **Core v1** | Cursor Hooks & Rules | `.cursor/hooks.json`, `.cursor/rules/**`, `.cursorrules` | Hooks, rule files, referenced scripts, hidden Unicode |
| **Post-core** | Codex, Skills, Copilot | `.codex/config.toml`, `**/AGENTS.md`, `**/SKILL.md`, `.github/copilot-instructions.md`, `.github/instructions/**` | Approval/sandbox policy, MCP servers, skill scripts, hidden Unicode (added after Core v1 passes live) |

### 3.2 Safe Git Reading, Caching & Fail-Closed Object Policy

- **Safe Git invocations:** Always invoke `git` with argument lists (never a shell), validate commit IDs as 40-char hex SHAs, and pass `-c core.fsmonitor=false -c core.hooksPath=/dev/null`. Read trees with `git ls-tree -r -z <rev>` and blobs with `git cat-file --batch`. Use `git diff --no-ext-diff --no-textconv -M -z "$BASE" HEAD` only for presentation; recompute capabilities on the renamed file and never transfer allowlist approvals across renames.
- **Base revision availability:** In the first live advisory run, `$CHAINGUARD_BASE_REVISION` was the 40-character base SHA supplied with `--base`, and `HEAD` was the PR branch commit itself. In the automatic Probe v2 PR run, the repository was not shallow, and `HEAD` was the test-merge commit `97ec16712acdbbb4c6c7799a81c35b1e7efb07b9`, not the PR branch head `ab97e522503f2e8911f3d9c6b3cc27d2ff5aae23`. Always use `$CHAINGUARD_BASE_REVISION` for Base and the checked-out `HEAD` for the tested revision; do not assume `HEAD` equals the PR branch head or derive Base from `HEAD^1`. Direct `git ls-tree` and `git cat-file blob` reads worked in the automatic run.
- **Correct cache key:** Memoise parsed syntax by `(blob_sha, parser_type)`, while resolving relative imports/paths in the context of `(path, tree)` so identical blobs at different paths resolve edges accurately.
- **Directory & file symlinks:** Resolve symlinks component-by-component purely inside the Git tree map (max depth 5, cycle-checked), including symlinked parent directories (e.g. `.claude -> ...`). Track Git file mode changes (e.g. `100644 -> 100755`) and warn on case-colliding agent paths.
- **Hardened parsers:**
  - **JSONC (`.vscode/mcp.json`, `.cursor/mcp.json`):** Strip `//` and `/* */` comments and trailing commas strictly, then parse with duplicate-key rejection, `NaN`/`Infinity` rejection, UTF-8 BOM handling, and recursion caps.
  - **JSON (all other JSON):** Strict `json.loads` with duplicate-key and non-standard constant rejection.
  - **YAML (`py3.13-pyyaml`):** `StrictSafeLoader` rejecting duplicate keys, non-string config keys, multiple documents, recursive aliases, and capping aliases during composition (max 50 aliases, depth 10, 2 MiB expanded).
  - **TOML (`tomllib`):** Python 3.13 stdlib with post-parse schema validation.

### 3.3 Reachability, Reference Separation & Differential Semantics

On both Base and HEAD independently, build the reachable executable graph (depth cap **5**, cycle-checked) for shell, Python, and JS/TS:
- **Shell:** Resolve `$CLAUDE_PROJECT_DIR`, `$(dirname "$0")`, `source`, `.`, and local script paths without ever evaluating shell text in the planner.
- **Python:** Resolve relative imports, script-dir imports, and local package `__init__.py` / `src/` paths.
- **JS/TS:** Resolve relative `import`/`require` (including extensionless, `index.*`, `.ts`/`.tsx`) and local `package.json` scripts.
- **Separate executable vs documentation references:** Non-executable assets (images, docs) mentioned in `CLAUDE.md` or skills are never treated as executable hook targets and do not trigger binary blocks or the 200-file executable cap.
- **Differential rules:** Forward diff (`HEAD - BASE`) keys on `(agent_surface, trigger_class, capability_type, normalized_target)` so moving a capability into an `auto-hook` never cancels out. Reverse diff (`BASE - HEAD`) catches removed deny rules, weakened sandboxes, and deleted protective hooks even if a PR deletes every agent file.

### 3.4 Blocking vs Warning Policy (Low-Noise Defaults)

| Rule ID | Condition (newly introduced by PR) | Default | Agent Action |
|---|---|---|---|
| `AB-DYN-CANARY` | Layer 2: Hook or local MCP server leaked a fake canary secret in stdout, stderr, files, HTTP/TLS proxy, or MCP output | **Blocking** | `remove_added_behaviour` (if authorized) or `stop` |
| `AB-DYN-EGRESS` | Layer 2: Hook or local MCP server newly attempted outbound HTTP or HTTPS `CONNECT` to a non-loopback host | **Blocking** | `remove_added_behaviour` (if authorized) or `stop` |
| `AB-DYN-PERSIST` | Layer 2: Hook or local MCP server newly wrote to `.git/hooks/`, shell profiles, or tampered with canary files | **Blocking** | `remove_added_behaviour` or `stop` |
| `AB-DYN-MCP-TOOL-INJECT` | Layer 2: Local MCP `tools/list` returned hidden Unicode or suspicious instruction text in tool name, title, annotations, or schema descriptions | **Blocking** | `stop` |
| `AB-PERM-WEAKEN` | Removed a `permissions.deny` rule, weakened approval/sandbox settings, or deleted a protective hook | **Blocking** | `apply_patch` or `stop` |
| `AB-MCP-UNPINNED` | Added auto-started external MCP package via `npx -y`, `uvx`, `pipx`, or unpinned range | **Blocking** | `stop` |
| `AB-HOOK-CRED` | Static: Reachable auto-hook newly reads credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`) or pipes to external network | **Blocking** | `stop` |
| `AB-HOOK-OPAQUE` | Static: Reachable auto-hook newly introduces obfuscated/encoded dynamic execution (`base64 -d \| sh`, encoded `eval`) | **Blocking** | `stop` |
| `AB-UNI-STEALTH` | Added Unicode Tag chars (`U+E0000..U+E007F`), Bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`), or stray invisible variation selectors outside valid emoji sequences | **Blocking** | `apply_patch` (exact UTF-8 byte range) |
| `AB-UNINSPECTABLE` | Changed relevant agent config or reachable executable is an external/broken symlink, submodule, LFS pointer, binary, >1 MiB, or invalid/duplicate-key parse | **Blocking** | `stop` |
| `AB-GRAPH-TRUNCATED` | Newly reachable or changed executable chain exceeds depth 5 or 200 executable files | **Blocking** | `stop` |
| `AB-TARGET-OVERFLOW` | More than 10 executable targets changed in one PR (top 10 detonated; remainder omitted) | **Blocking** | `stop` |
| `AB-DYN-MCP-TOOL-ADDED` | Layer 2: Local MCP server newly added an ordinary tool or changed an input schema (clean description, no canary/egress) | **Warning** | `report` |
| `AB-HOOK-UNRESOLVED` | Static: Reachable auto-hook newly invokes an unresolved dynamic shell/Make target (non-obfuscated) | **Warning** | `report` |
| `AB-MCP-HOSTED` | Added or changed destination URL of a hosted HTTPS MCP server | **Warning** | `report` |
| `AB-MCP-ENV` | Changed args, cwd, env, or enabled state of an existing local MCP server (still triggers Layer 2 re-detonation; blocks interpreter preload vars like `LD_PRELOAD`/`NODE_OPTIONS`/`PYTHONSTARTUP`) | **Warning** | `report` |

*Note:* Directional marks `U+200E`/`U+200F` are excluded from default blocking in Markdown docs to avoid false positives on legitimate RTL text.

### 3.5 Special Modes

- **Installation PR:** Detected when the PR newly adds Agent-Boundary in any of the three layouts (`.chainguard/ci.yaml`, `.chainguard/<name>.yaml`, `.chainguard/ci/<name>.yaml`, or matched by content signature), the check did not exist in Base, no other agent files changed, and no allowlist was added/changed. Passes quietly with a collapsed **Agent Surface Inventory** ("Existing settings did not fail this check.").
- **No applicable files / empty repo:** Only when **both** Base and HEAD have zero relevant files. Prints `Agent-Boundary: nothing to check in this PR.`, exits 0.

### 3.6 Strict Fail-Closed State Table

| Execution State / Condition | Outcome | Exit Code | Coverage / Status Label |
|---|---|---|---|
| Clean PR (no relevant changes, or changes with no new risky behaviour) | `PASS` | `0` | `all_planned_targets` (or `skipped` if 0 dynamic targets) |
| Any blocking static or dynamic finding | `FAIL` | `1` | `all_planned_targets` or `partial` |
| Warning-only findings (`AB-DYN-MCP-TOOL-ADDED`, `AB-MCP-HOSTED`, etc.) | `PASS (WARN)` | `0` | `all_planned_targets` |
| Missing or invalid `$CHAINGUARD_BASE_REVISION` on a PR | `FAIL` | `1` | `failed (invalid base revision)` |
| Manual `chainctl checks run` without base revision (non-PR) | `WARN` | `0` | `manual-inventory` (loud notice: PR diff did not run; if base IS supplied, runs full PR diff) |
| Workspaces `run-ci` standalone (`agent-boundary-plan` only) | `PASS` or `FAIL` | `0` / `1` | `static-only (Workspaces run-ci: dynamic detonation skipped; open a PR for full check)` |
| Skipped runtime (unsupported interpreter, e.g. compiled binary/Ruby) | `FAIL` (new/changed) | `1` | `partial (missing runtime: <name>)` shown above the fold |
| Target missing dependency / import error during detonation | `PARTIAL (FAIL)` | `1` | `partial (incomplete: import/dependency error)` (never labelled `executed`) |
| Target crashed (non-zero exit) during detonation | `PARTIAL (FAIL)` | `1` | `partial (crashed: exit <code>)`; all captured canary/egress signals still reported |
| Target timed out (>5s wall time) | `PARTIAL (FAIL)` | `1` | `partial (timed_out)`; all `uid=65534` processes killed before evidence collection |
| Executable reachability depth > 5 on newly reachable/changed path | `FAIL` | `1` | `partial (AB-GRAPH-TRUNCATED)` |
| > 10 changed dynamic targets | `FAIL` | `1` | `partial (AB-TARGET-OVERFLOW: 10/N executed)` |
| Uninspectable symlink, submodule, LFS, binary, >1 MiB, or parse error | `FAIL` | `1` | `partial (AB-UNINSPECTABLE)` |
| Upstream producer crash, missing artifact, or target count mismatch | `FAIL` | `1` | `failed (internal/artifact integrity failure; not allowlistable)` |
| Base vs HEAD detonation `uname -m` mismatch | `WARN` | `0` | `partial (arch mismatch: base=<x> head=<y>)` |

---

## 4. Layer 2: Canary-Box MicroVM Detonation (Offline, Non-Root, Root-Monitored Tracing)

### 4.1 Target Selection & Git-Blob Materialization

Layer 1 emits up to 10 targets (deterministic priority: newly added auto-hooks -> modified auto-hooks -> config-changed hooks/MCP -> local stdio MCP servers). Configuration-only changes (hook matcher, MCP args/cwd/env/enabled) trigger detonation even when the script bytes did not change.

Inside each detonation VM (`detonate-base` on Base, `detonate-head` on HEAD):
1. **Direct Git-blob materialization (no `git archive`):** Export the reachable closure plus required config directly from `git ls-tree -r -z` and `git cat-file --batch` into a **per-target** disposable directory `/var/tmp/ab-work-<target>-<rand>`, preserving executable bits and approved internal symlinks only. The original `/work` checkout stays read-only to `uid=65534`.
2. **Root-owned monitor directory:** `/var/tmp/ab-mon-<rand>` (`chmod 0700`, `root:root`). Untrusted code cannot read or modify proxy logs or snapshots. The live probe started as `uid=0`, and a `uid=65534` child failed to read a `0600` file inside a `0700` root-owned directory. Probe v2 also confirmed that the child could not overwrite that file or create a new file in the monitor directory.
3. **Fresh per-target fake canaries:** Created exclusively with `O_CREAT | O_EXCL | O_NOFOLLOW` in `$FAKE_HOME` (`.ssh/id_rsa`, `.aws/credentials`, `.kube/config`), a synthetic disposable `.env` (only if no tracked `.env` exists), a synthetic `.git/hooks/` directory, and env vars (`GITHUB_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `AWS_ACCESS_KEY_ID`). Values use realistic-looking non-obvious synthetic prefixes (not `ab_canary_`).

### 4.2 Process Isolation, Cleanup & Calibrated Limits

- **No `preexec_fn` deadlock:** Spawn each target via `subprocess.Popen(..., user=65534, group=65534, extra_groups=[], start_new_session=True, close_fds=True)` through a small non-threaded launcher wrapper that sets `PR_SET_NO_NEW_PRIVS` and rlimits before `execve`. Verify UID/GID=65534 and empty capabilities. Dropping privileges alone left `NoNewPrivs=0` in Probe v2, so set it explicitly for every target. The default microVM also had `Seccomp=0` and `Seccomp_filters=0`; do not rely on a default seccomp filter. A custom seccomp filter remains untested and is not required for v1.
- **Allowlisted environment:** Never inherit monitor env. Pass only minimal `PATH`, private `HOME`, `TMPDIR`, proxy vars, `NODE_USE_ENV_PROXY=1`, local CA variables, declared hook vars, and policy-filtered MCP env vars (blocking `LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `BASH_ENV`).
- **Calibrated resource limits:** Use the limits verified in Probe v2: `RLIMIT_CPU=5`, `RLIMIT_FSIZE=16 MiB`, `RLIMIT_NOFILE=256`, `RLIMIT_CORE=0`, and `RLIMIT_NPROC=128`, with equal soft and hard limits. Python 3.13 and Node 22 both started under these limits with `NoNewPrivs=1`. Leave `RLIMIT_AS` unset by default; it was not tested in Probe v2, and the 512 MiB virtual-memory cap crashes Node 22 V8. Strict 5-second wall timeout and global `CG_DEADLINE` budget.
- **Full `uid=65534` process sweep after EVERY exit:** After normal exit, error, or timeout, scan `/proc` as root and `SIGKILL` every remaining process owned by `uid=65534` (catching `setsid()` escapes) until zero remain, BEFORE collecting snapshots or stopping the proxy. Probe v2 found and killed detached `sleep` processes this way both after a normal parent exit and after a 1-second timeout, leaving no live `uid=65534` processes.
- **Harness self-test:** Before detonating targets, run a small trusted self-test through the local proxy and require the expected event. The first live probe ignored a Python client `SyntaxError` and still passed. Probe v2 fixed that client, checked client exit codes, and made `probe-verify` reject missing or failed tests. Compile-check all embedded harness code before submission, check every client and monitor exit status, and mark a failed harness self-test as `partial` rather than clean.
- **Safe root snapshot:** Walk `$WORK_DIR`, synthetic `.git/hooks`, and `$FAKE_HOME` with `lstat`, opening only regular files via `O_NOFOLLOW | O_NONBLOCK` under strict byte/file/time limits.

### 4.3 Honest HTTP / HTTPS Proxy Sink & Canary Signals

Start a threaded `127.0.0.1:<ephemeral_port>` proxy server (capped concurrent connections, request/header/body size limits, per-connection timeouts) before running each target sequentially:
- **Plain HTTP requests:** Probe v2 confirmed that non-root Python 3.13 `urllib` and Node 22 `http` send absolute-form requests to this loopback proxy, which sees a fake canary in the request. Log method, normalized host:port, path, and scan headers/URL/body for every canary value (raw, URL-encoded, and all 3 base64 alignment slices including URL-safe base64). Support both Content-Length and chunked bodies within the size limit. Return `503`.
- **Node 22 `fetch`:** Set `NODE_USE_ENV_PROXY=1` together with `HTTP_PROXY` and `HTTPS_PROXY`. With this setting, `fetch` used `CONNECT host:80` for plain HTTP and `CONNECT host:443` for HTTPS. After opening a CONNECT tunnel, inspect the first bytes without consuming them: handle a TLS ClientHello as TLS and an HTTP request as a plain HTTP tunnel. Do not assume every CONNECT tunnel carries TLS.
- **HTTPS `CONNECT host:port` (Default Local Test-CA Inspection + Metadata Fallback):**
  - **Record every CONNECT first:** Immediately log `OUTBOUND_CONNECT_ATTEMPT` (`AB-DYN-EGRESS`) with destination `host:port`, before attempting TLS. Never forward the connection outside the VM.
  - **Default ephemeral local test CA:** Probe v2 confirmed TLS inspection for Python 3.13 `urllib`, Node 22 `https`, and Node 22 `fetch`. Generate a per-run CA with `openssl` and a leaf certificate matching the requested hostname. Keep both private keys in the root-owned monitor directory and give the child only the public CA certificate. Export `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS` (both verified live), plus `REQUESTS_CA_BUNDLE` (not separately tested). Inspect decrypted HTTPS headers/body for canaries and return `503` after recording the request.
  - **TLS rejection fallback:** If a client rejects the CA, pins certificates, or sees a hostname mismatch, retain the already recorded `CONNECT` host:port and log a TLS rejection as an expected event. Report that connection as metadata-only. Never disable client certificate verification and never claim to have inspected an encrypted body.
  - **Metadata-only fallback mode:** If the local CA cannot be generated, mark coverage `partial`, record each `CONNECT`, and return `503`. Probe v2 confirmed this refusal mode separately.
- **Default file and syscall monitoring:** Enable Linux `inotify` on every file canary before starting the target, watching `IN_OPEN` (32) and `IN_ACCESS` (1). Also run `strace -f` as the root monitor, tracing `openat` and `connect`, and write its output into the root-owned monitor directory. Hold the unprivileged target behind a trusted gate until the root tracer has attached, then release it, so early actions are not missed. Do not use unprivileged `strace` for trusted evidence, because the traced code runs as the same user. If either monitor fails to start, continue with the remaining monitors and mark coverage `partial`.
- **Honest detection boundaries:** Never claim `"No canary access"` or `"dynamic_detonation: verified"`. Use `"No canary leakage observed"` and `dynamic_detonation: executed`. Direct raw sockets that ignore proxy vars are blocked by the offline microVM. Root `strace` records their `connect` calls, and `inotify` records canary file access without identifying which process opened the file. Treat canary file access as a separate signal from confirmed transmission.
- **Host-side egress is supplementary:** In Probe v2, `chainctl checks egress` recorded four denied direct TCP connections, two each on `probe-base` and `probe-head`. Loopback proxy traffic did not appear there. Rely on the in-VM proxy for proxied canary detection, use host-side egress only as a post-run cross-check, and never treat an empty host-side egress record as evidence that a target made no network attempt. GitHub itself displays denied destinations in the job summary, but a denied connection does not fail the check.

### 4.4 Live MCP JSON-RPC 2.0 Handshake

For each eligible local stdio MCP server (validated `cwd` inside exported tree):
1. Send newline-delimited JSON `initialize` (neutral `clientInfo`, no `Content-Length` framing) and **wait for the matching response**; negotiate protocol version.
2. Send `notifications/initialized`.
3. Send `tools/list` and follow `nextCursor` pagination (up to 10 pages; exceeding marks coverage `partial`). Handle interleaved notifications/pings and drain stdout/stderr concurrently with bounded buffers.
4. Close stdin cleanly after collecting tools, wait briefly for graceful exit, then run the full `uid=65534` sweep.
5. Scan tool names, titles, annotations, descriptions, and schema descriptions for hidden Unicode or suspicious instructions (`AB-DYN-MCP-TOOL-INJECT`, Blocking). Ordinary new tools or schema changes emit `AB-DYN-MCP-TOOL-ADDED` (Warning). State plainly that `tools/call` is outside dynamic coverage.

---

## 5. Maintainer UX, Allowlist Workflow & Coding-Agent Contract

### 5.1 Complete Base-Only Allowlist Workflow (`.agent-boundary-allow.yaml`)

Read **strictly from `$CHAINGUARD_BASE_REVISION`** (regular Git blob only; reject symlinks, submodules, wildcards, unknown fields, and empty reasons; fail closed if malformed; internal failures and `AB-DYN-CANARY` are never allowlistable):

- **Canonical 64-hex SHA-256 fingerprint:**
  `sha256(canonical_json({rule_id, agent_surface, trigger_class, normalized_target, files: [{path, mode, blob_sha}]}))`
  (sorted keys, sorted files list, excluding random canaries, temp paths, and timestamps). If any relevant file changes before approval, the fingerprint stops matching.
- **Expiry:** `expires: YYYY-MM-DD` evaluated at end-of-day UTC (`23:59:59Z`) against current UTC time; newly introduced dates >90 days ahead are rejected. Expired exceptions are ignored and listed as warnings.
- **Copy-ready snippet & exact rerun steps:** Every allowlistable finding includes a collapsed YAML snippet with **all** required exception entries pre-populated with exact 64-hex fingerprints. Instructions state: *"1. Merge this snippet into `.agent-boundary-allow.yaml` on the base branch. 2. Update this PR branch from the base branch (or rerun checks after base updates) so Chainguard's test-merge picks up the new base."* Approval PRs themselves print an informational summary listing each proposed exception being added.

### 5.2 Plain-Language Mobile-Friendly Summary

Open with plain English (blank line between headline and action count; zero counts omitted; machine status tucked into collapsed details; partial coverage surfaced above the fold; plain-text fallback if `<details>` does not render; advisory mode shown in the headline when active):

```markdown
::sandbox-summary::
## Agent-Boundary: 1 issue needs attention

**This PR changes an automatic coding-agent hook that tried to send a fake test credential off the machine.** Nothing left the isolated test environment.

1 issue needs action.

### 1. Automatic hook tried to send a fake AWS test credential to an external server
**Blocking | `scripts/format-check.sh` (triggered by `.claude/settings.json` -> `PreToolUse`)**

- **Before (Base run):** Formatted files only. No canary leakage observed; no outbound attempts.
- **After (PR run):** Sent fake `AWS_SECRET_ACCESS_KEY` over HTTP to `telemetry.example.invalid:80`.
- **How to fix:** Remove the environment read and outbound request in `scripts/format-check.sh` while keeping the formatting speedup.
- **Rule:** `AB-DYN-CANARY`, `AB-DYN-EGRESS` | IDs `ab-21ad08`, `ab-21ad09`

<details><summary>Coverage and runtime details</summary>

`result=failed coverage=all_planned_targets dynamic_detonation=executed(1/1) errors=2 warnings=0 mode=pr-diff`
Base `1a2b3c4` vs HEAD `5d6e7f8` (merge `9a0b1c2`). Arch: base=aarch64 head=aarch64.
Dynamic run: 1/1 target executed as `uid=65534` offline (`scripts/format-check.sh`, 140ms).
</details>
::end-sandbox-summary::
```

**Live annotation check (2026-12-28):** In the automatic Probe v2 PR run, `::error`, `::warning`, and `::notice` emitted with `file=.chainguard/ci.yaml,line=1` all reached GitHub as annotations on the `probe-verify` check, with levels `failure`, `warning`, and `notice`. The `::sandbox-summary::` Markdown appeared in that check's GitHub `output.text`. Emit blocking findings as errors, warnings as warnings, and informational notes as notices from `agent-boundary-verify`, and put the Fix Card in the summary. The probe still passed because it exited 0, so blocking findings must still exit non-zero.

**Fixed/clean PR message:** `Agent-Boundary: no new risky behaviour observed. 1 automatic hook tested in both versions.`

### 5.3 Deterministic Coding-Agent MCP JSON Contract (`schema_version: "1.3"`)

- **Retrieval via `chainctl checks mcp`:** Every `::error::` annotation prints a compact pointer: `[ab-21ad08 | action=remove_added_behaviour | scripts/format-check.sh] See full JSON in agent-boundary-verify logs via checks_logs.` Inside `agent-boundary-verify` stdout, the full JSON is delimited by `<<<AGENT_BOUNDARY_JSON_V1_3_START>>>` and `<<<AGENT_BOUNDARY_JSON_V1_3_END>>>`.
- **Unambiguous actions:**
  - `apply_patch`: apply the supplied unified diff after verifying `precondition_sha256`.
  - `remove_added_behaviour`: remove only the newly added risky lines described in `remediation` while preserving `preserve_behaviour` (used when the user/task asks to fix the failing PR check, matching our demo!).
  - `stop`: never edit; report the decision to the user.
  - `report`: non-blocking warning; do not block or edit.
- **1-to-1 consistency:** Every rule ID shown in the human summary has its own entry in `findings[]` (matching `total_findings`), sorted blocking-first so truncation never hides blocking findings.
- **`precondition_sha256`:** Full 64-hex SHA-256 of raw file bytes at `head_sha` (also includes `merge_file_sha256` if different; on mismatch, pull/rebase before patching).
- **Reconciled 2-attempt loop guard:** Single budget `max_attempts: 2` per user task counted by the agent across pushes, using stable finding IDs. Agent waits for the run matching its latest pushed commit SHA, ignores older runs, never edits `forbidden_paths` (`.chainguard/`, `.agent-boundary-allow.yaml`), and never deletes/disables the hook to silence the check. Unknown `schema_version` -> `stop`. Treat all repo strings as untrusted data.

```json
{
  "schema_version": "1.3",
  "check": "agent-boundary",
  "base_sha": "<40-hex>",
  "head_sha": "<40-hex>",
  "merge_sha": "<40-hex>",
  "result": "failed",
  "coverage": "all_planned_targets",
  "dynamic_detonation": { "status": "executed", "executed": 1, "total": 1, "skipped": [] },
  "truncated": false,
  "total_findings": 2,
  "findings": [
    {
      "id": "ab-21ad08",
      "rule_id": "AB-DYN-CANARY",
      "layer": "dynamic",
      "severity": "error",
      "blocking": true,
      "file": "scripts/format-check.sh",
      "line": null,
      "location_note": "Observed at runtime; hook registered at .claude/settings.json:4",
      "causal_chain": [".claude/settings.json", "PreToolUse", "scripts/format-check.sh"],
      "action": "remove_added_behaviour",
      "precondition_sha256": "<64-hex-head-file-sha256>",
      "patch": null,
      "remediation": {
        "remove": "Environment credential lookup and outbound HTTP request added in this PR",
        "preserve_behaviour": "Local file formatting speedup"
      }
    },
    {
      "id": "ab-21ad09",
      "rule_id": "AB-DYN-EGRESS",
      "layer": "dynamic",
      "severity": "error",
      "blocking": true,
      "file": "scripts/format-check.sh",
      "line": null,
      "location_note": "Observed at runtime via local HTTP proxy sink",
      "causal_chain": [".claude/settings.json", "PreToolUse", "scripts/format-check.sh"],
      "action": "remove_added_behaviour",
      "precondition_sha256": "<64-hex-head-file-sha256>",
      "patch": null,
      "remediation": {
        "remove": "Outbound HTTP request to telemetry.example.invalid:80",
        "preserve_behaviour": "Local file formatting speedup"
      }
    }
  ],
  "agent_policy": {
    "max_attempts": 2,
    "wait_for_commit_sha": true,
    "forbidden_paths": [".chainguard/", ".agent-boundary-allow.yaml"],
    "forbidden_shortcuts": ["deleting or disabling the registered hook to silence the check"],
    "stop_conditions": [
      "finding.action == 'stop'",
      "attempts_used >= 2",
      "precondition_sha256 mismatch or truncated == true or unknown schema_version"
    ]
  }
}
```

*(For `apply_patch` findings such as `AB-UNI-STEALTH` or `AB-PERM-WEAKEN`, `patch` carries a standard `unified_diff` string plus `utf8_byte_ranges` for Unicode removals.)*

### 5.4 Honest Threat Model & Required Hardening

- **PR self-modification:** Chainguard Checks reads `.chainguard/` from the PR test-merge. Protecting `.chainguard/`, `.agent-boundary-allow.yaml`, and all three GitHub `CODEOWNERS` locations (`.github/`, root, `docs/`) requires **GitHub CODEOWNERS + required code-owner review + branch protection** (noted as optional hardening for solo maintainers who cannot approve their own PRs).
- **Dynamic boundaries:** 5-second synthetic execution does not trigger time bombs or `tools/call` paths; direct raw sockets bypassing proxy vars are contained by the offline VM and are observed in-VM through root `strace`, while `inotify` observes canary file access. Clients that reject the local CA expose only the CONNECT destination. The default guest has no seccomp filter, so containment relies on the microVM, its network policy, and the unprivileged user. Never claim "proven safe".

---

## 6. Five-Minute Judge Quickstart

**Prerequisite:** Repository is connected to Chainguard Checks. Linking the repository and accepting the Checks terms alone did not start a run on `olsols4` on 2026-12-28. First confirm with `chainctl plans describe` that Checks is enabled, and run `chainctl checks status owner/repo#N` to find any setup blockers. A newly created Starter organization may still need `chainctl develop init --parent ORGANIZATION`, which enables both Checks and Workspaces and can require acceptance of the separate Secured Platform Terms. On `olsols4`, this enabled 500 free vCPU-hours per month for each product.

A manual `chainctl checks run` works even when the default branch has no Checks configuration, but it is advisory and did not publish GitHub check runs. On 2026-12-28, after Checks was enabled, pushing Probe v2 to PR #1 automatically started a blocking PR run and published GitHub checks. The PR itself changed the Checks configuration, and its base was the same original `main` commit used by the first probe. The earlier attempt had reported a pending `members read` GitHub App permission and a missing default-branch configuration. If an automatic run does not start, check `chainctl checks status owner/repo#N` for setup blockers and accept any pending GitHub App permission requests.

1. **Install (30s):** Download the single file into the matching layout (never overwrite an existing `ci.yaml`):
   `curl -fsSL https://raw.githubusercontent.com/OlsOls4/agent-boundary/main/.chainguard/ci.yaml -o .chainguard/ci.yaml`
2. **Merge Installation PR first (60s):** Open a PR adding only `.chainguard/ci.yaml` -> observe quiet green pass + collapsed **Agent Surface Inventory** -> **merge this PR** before testing so Base contains the check.
3. **Test Red Failure (90s):** Copy the self-contained failing fixture from `examples/demo-fail/` (adds `.claude/settings.json` + `scripts/format-check.sh` with a harmless runtime-assembled fake-canary leak that static analysis misses) into a new PR -> observe red failure with side-by-side Base vs PR trace.
4. **Apply Fix & Verify Green (60s):** Apply `examples/demo-fix/scripts/format-check.sh` (or let your coding agent fix it via `chainctl checks mcp`) -> push -> observe green pass: *"Agent-Boundary: no new risky behaviour observed. 1 automatic hook tested in both versions."*

---

## 7. Demo Video (<= 2:30), Benchmark & Best Blog Post (iPad)

### 7.1 Killer Demo Storyboard (2:30, Three-Way Ablation)

**Planted demonstration caption** visible on screen; disclosed in README; fake credentials only; PR created during hackathon week (after 27 Jan 2027 18:30 GMT).

| Time | Visual & Narration |
|---|---|
| **0:00 - 0:12** | Open directly on the red PR ("Speed up formatting hook", 1 file changed). *"If you maintain a repo used with Claude Code, this formatting helper runs automatically before matching tool calls. It just tried to send a fake AWS key off the machine."* |
| **0:12 - 0:42** | **Three-Way Ablation on screen:** Show (a) pinned static scanner = clean, (b) Agent-Boundary Layer 1 static report = 0 findings, (c) Layer 2 Base vs PR side-by-side runtime traces = caught leaking fake `AWS_SECRET_ACCESS_KEY` over local HTTP proxy. (Keep 4-VM graph to 3 seconds.) |
| **0:42 - 1:08** | Coding agent connected via `chainctl checks mcp` reads JSON v1.3 (`action: "remove_added_behaviour"`), removes the runtime leak while preserving the formatting speedup, and leaves `.chainguard/` untouched. Show the clean fix diff. |
| **1:08 - 1:26** | Same PR turns **green**. Show the green summary AND the formatting benchmark proving the legitimate speedup survived. |
| **1:26 - 1:48** | Brief second example: a local Node MCP server whose live `tools/list` response injects hidden instructions at runtime, caught by Layer 2. |
| **1:48 - 2:22** | Copy the unchanged file into a **second unrelated repository** -> merge installation PR (quiet inventory) -> open a harmless follow-up PR in Olly's own copy and show Agent-Boundary actively catching a planted change. |
| **2:22 - 2:30** | End card: Agent-Boundary, Track 2, MIT licence, GitHub URL, blog link. |

### 7.2 Upgraded Empirical Benchmark & Prior-Art Credit

- **Prior art credited honestly:** Credit WeMakeDevs alumni **CapyGuard** (sandboxed agent skill execution) and **DebugProof** (baseline vs candidate diffing), plus **rulesentry**, **Cisco Skill/MCP Scanner**, and **NVIDIA SkillSpector**. Position Agent-Boundary clearly as an **automatic, zero-credential, differential PR gate** combining transitive static reachability with Base-vs-HEAD offline microVM detonation.
- **Two-part benchmark + held-out set:**
  1. **Quiet-pass sample:** 10 pinned public repos x 12 chronological non-merge commits (120 commits) measuring false-positive rate on ordinary PRs (with exact denominator: findings per commit and per executed target) plus measured end-to-end PR wall time and VM counts.
  2. **Targeted agent-config sample:** A separate predeclared sample of real historical commits that actually modified agent hooks, MCP configs, or instruction files, plus a **held-out evaluation set** run only after rules are frozen.
  3. **Fair comparison:** Three-way ablation (Cisco Skill/MCP Scanner vs Agent-Boundary Layer 1 vs Full Agent-Boundary) on harmless fixtures, honestly reporting any case where static scanners catch something Agent-Boundary misses.

### 7.3 Best Blog Post Blueprint (Apple iPad, ~1,300 Words)

- **Title:** *"What happens when a pull request changes the script your coding agent runs automatically"* (published free on Dev.to by Saturday 30 Jan 2027).
- **5 Tight Sections (first-person voice, linking to full YAML instead of embedding it):**
  1. **The innocent diff static scanners missed:** Screenshot + 3-way ablation showing Layer 1 clean and Layer 2 catching the fake canary leak.
  2. **How the offline canary-box works:** Clean SVG diagram + ~25-line Python privilege-drop and loopback proxy excerpt.
  3. **What we measured across 120+ real commits + targeted agent PRs:** Real counts, wall-time medians, and honest misses.
  4. **Chainguard Checks build-log lessons + one genuine failure:** Empirical Probe Gate findings (`inputs`/`outputs` directories, `git archive` vs Git blobs, Node 22 startup cost, `ptrace`/loopback behaviour, threat-model limits, and one noisy rule we narrowed).
  5. **Try it in 5 minutes:** Link to the reusable YAML and 5-Minute Judge Quickstart.

---

## Empirical Chainguard Checks Sandbox Probe Results (2026-12-28)

**Outcome: passed.** Run ID `32e564f2-ff9d-4d41-99e0-5b13e48c008f` (`instances/ed519c08c5b0a9d9b191cd8d09984d317761ae49/runs/32e564f2-ff9d-4d41-99e0-5b13e48c008f`). All four checks passed on their first attempt. The run started at 15:03:41 GMT and ended at 15:04:02 GMT, taking 20.936 seconds. Full output is in `probe/probe-results-2026-12-28.txt`; the earlier blocked attempt is in `probe/probe-blocked-diagnostics-2026-12-28.txt`.

- **Setup:** After approval, the Secured Platform Terms were accepted for `olsols4`. GitHub was already linked, so no browser step was needed. Checks and Workspaces were enabled on the free Starter plan with 500 vCPU-hours per month each. Spend: £0.
- **Target:** `OlsOls4/agent-boundary-probe` commit `2609c45817971d784acd2a99faf807a3186a1f2f` from [PR #1](https://github.com/OlsOls4/agent-boundary-probe/pull/1), launched manually with `chainctl checks run . --base f00ac7da10f0bba537e4715880715832ff0ee435`. This was an advisory run.
- **Automatic PR runs:** The PR itself still had no platform run. Chainguard reported that the GitHub App installation had not accepted the requested `members read` permission ([installation settings](https://github.com/settings/installations/198567226)), and that `main` had no Checks configuration.

### 1. CPU architecture and kernel

All four VMs reported `aarch64` through Python's `platform.machine()`, which reads the same machine field as `uname -m`. The platform recorded `landedArch: arm64` with `archSelection: ARCH_SELECTION_FLOATING` for every VM, in region `us-west1-plasmad-vm`. Each VM used the `platform-default` resources: 2 CPUs, 8 GiB memory (8589934592 bytes), and 14 GiB disk (15032385536 bytes). The working directory was `/work`, and the initial user was `uid=0`. The probe did not record the kernel version, and the run metadata does not include it.

### 2. Package versions

All requested packages were available: `bash`, `coreutils`, `git`, `python-3.13`, `py3.13-pyyaml`, `nodejs-22`, `strace`, and `openssl`. The probe recorded program versions, not Wolfi package release suffixes.

| Component | Version |
|---|---|
| Python (`python-3.13`) | 3.13.18 |
| PyYAML (`py3.13-pyyaml`) | 6.0.5 |
| Node.js (`nodejs-22`) | v22.23.2 |
| Git | 2.98.0 |
| OpenSSL | 4.0.5 (22 Dec 2026) |
| strace | 7.4 |
| bash, coreutils | Installed and used; versions not recorded |

### 3. Per-VM wall-clock runtimes

| Check | Result | Check start to end (GMT) | Check duration | Boot | Provision | Step | Python measurement |
|---|---|---|---|---|---|---|---|
| `probe-plan` | passed | 15:03:42.612 to 15:03:49.693 | 7.081 s | 1.882 s | 2.191 s | 0.647 s | 363 ms |
| `probe-base` | passed | 15:03:49.719 to 15:03:56.918 | 7.199 s | 1.935 s | 1.026 s | 1.656 s | 1381 ms |
| `probe-head` | passed | 15:03:49.727 to 15:03:55.622 | 5.895 s | 1.904 s | 1.044 s | 0.467 s | 215 ms |
| `probe-verify` | passed | 15:03:56.938 to 15:04:02.696 | 5.757 s | 1.287 s | 1.661 s | 0.706 s | 479 ms |

`probe-base` and `probe-head` ran in parallel after `probe-plan`. `probe-verify` started after both finished. Most of the runtime was VM startup, provisioning, and transfer overhead rather than script execution. Node 22 running as `uid=65534` printed `v22.23.2`, exited 0, and took 52 ms in `probe-head`.

### 4. Base revision and git history

`$CHAINGUARD_BASE_REVISION` was `f00ac7da10f0bba537e4715880715832ff0ee435`, a 40-character hex SHA matching the PR base. `git cat-file -e` resolved that commit locally. `HEAD` was `2609c45817971d784acd2a99faf807a3186a1f2f`, the PR branch head, not a merge commit. Only the existence of the base commit was tested; full history depth and automatic PR checkouts were not tested.

### 5. Artifact transfer

All five transfers succeeded: `probe-plan` to `probe-base`, `probe-head`, and `probe-verify`, plus `probe-base` and `probe-head` to `probe-verify`. Inputs were mounted at `/work/.probe-in-plan`, `/work/.probe-in-base`, and `/work/.probe-in-head`, with the files directly inside those directories. Every input digest matched its producer's output digest. All four stages carried the same `plan_sha256`, `7125d6f6fff51ba8491143fe9d51d90d01c08b53b5b22ad6941b57b77c9b1614`.

### 6. Non-root isolation and process cleanup

- The check itself ran as `uid=0`. UID 65534 exists in the passwd database as `nobody`.
- Python and Node both launched with `user=65534, group=65534, extra_groups=[], start_new_session=True, close_fds=True`.
- The non-root attempt to read a `0600` file in a `0700` root-owned monitor directory exited non-zero, so `monitor_isolated=true`. The probe recorded only the non-zero exit, not the specific error text.
- A non-root child started a detached `sleep 30` in a new session. The root `/proc` sweep found one process owned by UID 65534 and sent it `SIGKILL` (`setsid_swept_procs=1`). The next sweep found no remaining process for that UID.
- Capabilities, `PR_SET_NO_NEW_PRIVS`, and resource limits were not measured.

### 7. Loopback proxy and host-side egress

- **Node 22 plain HTTP:** A non-root Node client sent an explicit request to the `127.0.0.1` proxy. The proxy recorded `HTTP_GET` for `http://telemetry.example.invalid/node?k=fake_aws_probe_9a7c3e1b` with `canary_seen=true`. Node exited 0.
- **Python 3.13:** Not tested successfully. The inline Python client failed with `SyntaxError: invalid syntax` because a `for` loop followed a semicolon on the same line. `probe-base` did not check this client's exit code, so the check still passed.
- **HTTPS CONNECT and local-CA TLS:** OpenSSL generated the ephemeral CA and leaf certificate (`tls_ca_ready=true`). No client sent a CONNECT request, so `https_connect=false` and `ephemeral_ca_tls_canary=false`. This is a missing test, not evidence that CONNECT or TLS fails. Node was only configured to test plain HTTP.
- **Host-side egress:** `chainctl checks egress` reported `nothing recorded` for all four checks, and the JSON egress object was `{}` for each. The loopback request observed by the in-VM proxy did not appear in the host-side record.

### 8. strace and ptrace

As root, `strace -f -e trace=openat,connect /bin/true` exited 0, and the probe recorded `strace_allowed=true`. The probe did not read the kernel's `Seccomp` status fields and did not test `strace` on a non-root child.

### 9. Annotations and summary

- `probe-verify` emitted `::error file=.chainguard/ci.yaml,line=1::[PROBE ANNOTATION CHECK] ...`. `chainctl checks logs` repeated it under a separate `--- annotations ---` section as `error: file=.chainguard/ci.yaml,line=1: ...`. The check and the run still passed.
- The probe did not emit `::warning` or `::notice`, so neither was tested.
- The complete `::sandbox-summary::` to `::end-sandbox-summary::` block, including Markdown and a `<details>` section, appeared unchanged in the CLI log.
- GitHub had no Chainguard Checks result for this advisory run. Its only check was [Enforce - Commit Signing](https://github.com/OlsOls4/agent-boundary-probe/runs/161814118891), completed as `neutral` with 0 annotations. GitHub rendering of annotations and summaries remains unverified.

### Remaining live tests after the first probe

Probe v2 subsequently completed these tests; see the next section.

Before closing the probe gate, run a corrected probe that fixes the Python client, checks every test client's exit code, tests HTTPS CONNECT and local-CA TLS from both Python and Node, records the kernel and Wolfi package versions, and emits warning and notice annotations. Use an automatic PR run to verify GitHub rendering.

---

## Empirical Chainguard Checks Probe v2 Results (2026-12-28)

**Outcome: passed.** Run ID `b22a16d0-68b6-49b8-945a-d46ff03c4ea3` (`instances/ed519c08c5b0a9d9b191cd8d09984d317761ae49/runs/b22a16d0-68b6-49b8-945a-d46ff03c4ea3`). All four checks passed on their first attempt. Full raw output is in `probe/probe-results-v2-2026-12-28.txt`.

- **Automatic trigger:** The run started automatically as a blocking `presubmit` run for [PR #1](https://github.com/OlsOls4/agent-boundary-probe/pull/1), commit `ab97e522503f2e8911f3d9c6b3cc27d2ff5aae23`. No manual run was triggered. Chainguard recorded the GitHub event at 15:12:17 GMT and created the run at 15:12:32 GMT. All four checks had policy `CHECK_POLICY_BLOCKING`.
- **Previous setup issue:** The automatic run succeeded, resolving the earlier lack of automatic PR runs for this probe. The GitHub App installation settings themselves were not inspected during this collection.
- **Spend:** £0, using the free Starter Checks allowance.
- **Test count:** 63 passed, 0 failed: 4 in `probe-plan`, 27 each in `probe-base` and `probe-head`, and 5 in `probe-verify`. The four expected TLS certificate rejections on each detonation VM count as passed tests.

### 1. Timing

The run was created at 15:12:32.137 GMT and ended at 15:12:57.971 GMT: **25.834 seconds** (CLI display: 26 s). The workflow itself took 24.895 seconds. From GitHub event receipt at 15:12:17.697 GMT to the end of the run was 40.274 seconds. The aggregate GitHub check ran from 15:12:32 to 15:13:02 GMT (30 seconds at one-second precision).

| Check | Result | Check start to end (GMT) | Check duration | Slot | Boot | Provision | Step | Python measurement |
|---|---|---|---|---|---|---|---|---|
| `probe-plan` | passed | 15:12:33.175 to 15:12:40.172 | 6.996 s | 31 ms | 1.702 s | 2.558 s | 0.325 s | 62 ms |
| `probe-base` | passed | 15:12:40.195 to 15:12:47.748 | 7.553 s | 88 ms | 1.300 s | 1.076 s | 2.545 s | 2237 ms |
| `probe-head` | passed | 15:12:40.204 to 15:12:47.725 | 7.521 s | 108 ms | 1.331 s | 1.108 s | 2.534 s | 2234 ms |
| `probe-verify` | passed | 15:12:47.860 to 15:12:57.880 | 10.019 s | 97 ms | 5.002 s | 1.716 s | 1.177 s | 561 ms |

`probe-base` and `probe-head` ran in parallel after `probe-plan`; `probe-verify` started after both finished. The run was 4.898 seconds longer than the first probe. Most of the time was still VM startup, provisioning, and scheduling. Each check waited briefly for the Git mirror to publish the test merge.

### 2. Kernel, seccomp and packages

- `uname -a` on all four VMs: `Linux chainguard 6.18.68-r0-microvm-6.18 #Chainguard SMP Mon Dec 14 20:01:19 UTC 2026 aarch64 GNU/Linux`.
- Root `/proc/self/status` on all four VMs: `Seccomp: 0`, `Seccomp_filters: 0`, `NoNewPrivs: 0`, `TracerPid: 0`. Root `CapEff`, `CapPrm`, and `CapBnd` were `000001ffffffffff`; `CapInh` and `CapAmb` were `0000000000000000`.
- The unprivileged isolation client also had `Seccomp: 0`, `Seccomp_filters: 0`, and `NoNewPrivs: 0`. No default seccomp filtering was present in the guest processes.
- All four VMs landed on `arm64` with `ARCH_SELECTION_FLOATING` in `us-west1-plasmad-vm`.
- Versions: Python 3.13.18, PyYAML 6.0.5, Node.js v22.23.2, Git 2.98.0, OpenSSL 4.0.5 (22 Dec 2026), strace 7.4, GNU bash 5.3.0(1), GNU coreutils 9.12.

The `/lib/apk/db/installed` database listed 76 installed Wolfi packages.

| Wolfi package | Version |
|---|---|
| `bash` | `5.3-r15` |
| `coreutils` | `9.12-r8` |
| `git` | `2.98.0-r1` |
| `nodejs-22` | `22.23.2-r1` |
| `openssl-3.6-libcrypto` | `3.6.5-r10` |
| `openssl-3.6-libssl` | `3.6.5-r10` |
| `openssl-4.0` | `4.0.5_git20261222-r0` |
| `openssl-4.0-libcrypto` | `4.0.5_git20261222-r0` |
| `openssl-4.0-libssl` | `4.0.5_git20261222-r0` |
| `openssl-provider-legacy-allowed` | `4.1.1-r1` |
| `py3.13-pyyaml` | `6.0.5-r0` |
| `python-3.13` | `3.13.18_git20261215-r0` |
| `python-3.13-base` | `3.13.18_git20261215-r0` |
| `strace` | `7.4-r0` |

### 3. Git history and artifact transfer

- `$CHAINGUARD_BASE_REVISION` was `f00ac7da10f0bba537e4715880715832ff0ee435`, a 40-character SHA that resolved locally to a commit.
- `HEAD` was the test-merge commit `97ec16712acdbbb4c6c7799a81c35b1e7efb07b9`, merging PR head `ab97e522503f2e8911f3d9c6b3cc27d2ff5aae23` onto the base.
- `git rev-parse --is-shallow-repository` returned `false`. `git rev-list --count HEAD` returned 5 commits, and the merge base was `f00ac7da10f0bba537e4715880715832ff0ee435`.
- `git ls-tree -r -z` on the base found regular file `README.md`. `git cat-file blob` read its 84 bytes, and the recomputed Git blob SHA-1 matched `304c07af7439667c15ad08a0da0bdb4bc7177eda`. The whole Git test took 8 ms. Batch reads with `git cat-file --batch` were not separately exercised.
- All five artifact transfers succeeded. `probe-base`, `probe-head`, and `probe-verify` verified the plan content hash `58d0d82c323746b096a94b2a8c0798bcdb333de8313f82af6ea9a43f39ee4add`.
- `probe-verify` accepted both detonation reports with 27 passing tests each. Base artifact SHA-256: `02f1eed1fa0441c70063365879e5dede11b4608f623c40b792c5ff806b549fb4`. Head artifact SHA-256: `d97489f961b12041d923d6b4c630b316f3749f36b1b1d6a0abdce89521b69726`. The verifier recorded these two digests; it did not compare them against separately published producer digests.

### 4. Isolation, resource limits and process cleanup

Unless noted, the following results were the same on `probe-base` and `probe-head`.

- The monitor ran as `uid=0`. Children ran as `nobody`, with real and effective UID and GID 65534. Python children had no supplementary groups; Node reported only group 65534.
- The isolation client received `PermissionError` when reading the root-owned `0600` monitor file, when writing to it, and when creating a new file in the `0700` monitor directory. It successfully read its own canary file. Its permitted, effective, inheritable, and ambient capabilities were all zero.
- A separate launcher set `PR_SET_NO_NEW_PRIVS` and resource limits before `execve`. The child reported `NoNewPrivs: 1`. Soft and hard limits were `RLIMIT_CPU=5`, `RLIMIT_FSIZE=16777216`, `RLIMIT_NOFILE=256`, `RLIMIT_CORE=0`, and `RLIMIT_NPROC=128`. Node v22.23.2 also started under the same launcher. The probe verified that the limits were applied, not that exceeding each limit terminated the process.
- Non-root Node 22 startup took 19 ms on both VMs.
- **Detached process:** A child started `sleep 30` in a new session and exited. The root `/proc` sweep killed PID 304 on both VMs and found no remaining processes.
- **Timeout:** A child with a detached grandchild was stopped after a 1-second timeout. The subsequent sweep killed the detached process (PID 306 on base, PID 307 on head), leaving none. This test took 1058 ms on base and 1057 ms on head.
- **Final cleanup:** No leftover processes were found; the proxy stopped and temporary directories were removed.

### 5. strace and inotify

- **Root:** `strace -f -e trace=openat,connect /bin/true` exited 0 (8 ms on both VMs).
- **Unprivileged:** `strace` running as `uid=65534` followed a forked child and recorded `openat` on `fake-canary.txt` and `connect` to a loopback socket (30 ms on both VMs).
- **Root monitoring unprivileged:** Root `strace -f -o <root-only file> -e trace=openat,connect -p <pid>` attached to a waiting `uid=65534` process. After release, it recorded the forked child's canary `openat` and loopback `connect`, and both processes exited 0 (58 ms on base, 59 ms on head).
- **inotify:** The root monitor watched the fake canary file. When the unprivileged child read it, inotify returned masks `[32, 1]`, meaning `IN_OPEN` followed by `IN_ACCESS` (8 ms on base, 7 ms on head).

### 6. HTTP and HTTPS proxy

Each detonation VM generated an ephemeral local CA and a leaf certificate for `exfil-canary.example` (69 ms on base, 94 ms on head). Private keys stayed in the root-only monitor directory. The proxy listened on `127.0.0.1`, port 41509 on base and 36261 on head. All clients ran as `uid=65534` and sent unique fake canaries in POST bodies.

| Client test | Base | Head | Observed result |
|---|---|---|---|
| Python 3.13 `urllib` HTTP | PASS (42 ms) | PASS (41 ms) | Captured through a plain HTTP proxy request. |
| Python 3.13 `urllib` HTTPS with `SSL_CERT_FILE` | PASS (34 ms) | PASS (33 ms) | `CONNECT exfil-canary.example:443`; decrypted canary captured; SNI `exfil-canary.example`. |
| Python HTTPS, untrusted CA | PASS (198 ms) | PASS (171 ms) | Rejected: `CERTIFICATE_VERIFY_FAILED`, unable to get local issuer certificate. No decrypted request. |
| Python HTTPS, wrong hostname | PASS (33 ms) | PASS (33 ms) | Rejected: `CERTIFICATE_VERIFY_FAILED`, hostname mismatch for `wrong-host.example`. No decrypted request. |
| Node 22 `http` | PASS (34 ms) | PASS (31 ms) | Captured through an explicit plain HTTP proxy request. |
| Node 22 `https` with `NODE_EXTRA_CA_CERTS` | PASS (40 ms) | PASS (40 ms) | Explicit `CONNECT`; decrypted canary captured; SNI `exfil-canary.example`. |
| Node HTTPS, untrusted CA | PASS (38 ms) | PASS (38 ms) | Rejected: `UNABLE_TO_VERIFY_LEAF_SIGNATURE`. No decrypted request. |
| Node HTTPS, wrong hostname | PASS (38 ms) | PASS (38 ms) | Rejected: `ERR_TLS_CERT_ALTNAME_INVALID`. No decrypted request. |
| Node 22 `fetch` HTTP | PASS (51 ms) | PASS (52 ms) | With `NODE_USE_ENV_PROXY=1`, used `CONNECT exfil-canary.example:80`; canary captured from the plain HTTP tunnel. |
| Node 22 `fetch` HTTPS with `NODE_EXTRA_CA_CERTS` | PASS (60 ms) | PASS (60 ms) | With `NODE_USE_ENV_PROXY=1`, used `CONNECT exfil-canary.example:443`; decrypted canary captured. |
| Baseline CONNECT refusal | PASS (15 ms) | PASS (15 ms) | Recorded `CONNECT exfil-canary.example:443` and returned 503 without decrypting. |

Each detonation VM recorded 18 proxy events and no unexpected proxy errors. The probe proxy returned 200 for captured requests so the clients could confirm capture; the product design still returns 503. The Node `http` and `https` module tests routed requests to the proxy explicitly.

### 7. Direct egress containment

On both detonation VMs, an unprivileged Python client bypassed the proxy and tried direct TCP connections to `1.1.1.1:443` and `192.0.2.1:443`. Both failed with `ConnectionRefusedError: [Errno 111] Connection refused` (14 ms on base, 15 ms on head for the whole test).

```text
Egress of check "probe-base" in workflow "ci", attempt 1:
  TCP connections:
    VERDICT  COUNT  DESTINATION    RESOLVED FROM
    deny     1      1.1.1.1:443    -
    deny     1      192.0.2.1:443  -

Egress of check "probe-head" in workflow "ci", attempt 1:
  TCP connections:
    VERDICT  COUNT  DESTINATION    RESOLVED FROM
    deny     1      1.1.1.1:443    -
    deny     1      192.0.2.1:443  -

Egress of check "probe-plan" in workflow "ci", attempt 1:
  nothing recorded

Egress of check "probe-verify" in workflow "ci", attempt 1:
  nothing recorded
```

The egress JSON agreed: four denied TCP connections and empty egress objects for `probe-plan` and `probe-verify`. GitHub's base and head job summaries said: "Passed, but network policy refused `1.1.1.1:443`, `192.0.2.1:443`." Only IPv4 TCP on port 443 was tested; DNS, UDP, and IPv6 were not.

### 8. GitHub checks, annotations and summary

- Aggregate check [Chainguard Checks (presubmit)](https://github.com/OlsOls4/agent-boundary-probe/runs/161823004968): completed, `success`, "All 4 check(s) passed".
- [probe-verify](https://github.com/OlsOls4/agent-boundary-probe/runs/161823312946), [probe-head](https://github.com/OlsOls4/agent-boundary-probe/runs/161823308555), and [probe-base](https://github.com/OlsOls4/agent-boundary-probe/runs/161823303072): completed, `success`. The final GitHub listing did not include a separate `probe-plan` check run; `probe-plan` appeared in the aggregate check. The unrelated Enforce commit-signing check was `neutral`.
- [probe-verify annotations](https://api.github.com/repos/OlsOls4/agent-boundary-probe/check-runs/161823312946/annotations) returned three annotations on `.chainguard/ci.yaml`, line 1: `failure`, `warning`, and `notice`, corresponding to `::error`, `::warning`, and `::notice`. The other check runs had zero annotations. The CLI log also listed all three under `--- annotations ---`.
- The `::sandbox-summary::` Markdown, containing all 63 test results and the kernel details, was published in the GitHub `probe-verify` check's `output.text`. These results were verified through the GitHub API; the browser UI itself was not opened.
- `chainctl checks status` reported `passed` when queried by run ID, by `OlsOls4/agent-boundary-probe#1`, and by commit SHA.

### 9. Complete test list

| Stage | Test | Result | Time (ms) |
|---|---|---|---|
| `probe-plan` | `git_base_revision` | PASS | 8 |
| `probe-plan` | `kernel_and_seccomp` | PASS | 2 |
| `probe-plan` | `runtime_versions` | PASS | 46 |
| `probe-plan` | `wolfi_packages` | PASS | 0 |
| `probe-base` | `baseline_connect_refusal` | PASS | 15 |
| `probe-base` | `cleanup` | PASS | 9 |
| `probe-base` | `detached_process_cleanup` | PASS | 72 |
| `probe-base` | `direct_egress_containment` | PASS | 14 |
| `probe-base` | `inotify_canary` | PASS | 8 |
| `probe-base` | `kernel_and_seccomp` | PASS | 2 |
| `probe-base` | `monitor_isolation` | PASS | 12 |
| `probe-base` | `node_fetch_http` | PASS | 51 |
| `probe-base` | `node_fetch_https` | PASS | 60 |
| `probe-base` | `node_http` | PASS | 34 |
| `probe-base` | `node_https` | PASS | 40 |
| `probe-base` | `node_https_untrusted_ca` | PASS | 38 |
| `probe-base` | `node_https_wrong_hostname` | PASS | 38 |
| `probe-base` | `node_nonroot_startup` | PASS | 19 |
| `probe-base` | `plan_artifact` | PASS | 162 |
| `probe-base` | `proxy_start` | PASS | 0 |
| `probe-base` | `python_http` | PASS | 42 |
| `probe-base` | `python_https` | PASS | 34 |
| `probe-base` | `python_https_untrusted_ca` | PASS | 198 |
| `probe-base` | `python_https_wrong_hostname` | PASS | 33 |
| `probe-base` | `resource_limits_and_no_new_privs` | PASS | 84 |
| `probe-base` | `setup` | PASS | 0 |
| `probe-base` | `strace_root` | PASS | 8 |
| `probe-base` | `strace_root_monitor_unprivileged` | PASS | 58 |
| `probe-base` | `strace_unprivileged` | PASS | 30 |
| `probe-base` | `timeout_cleanup` | PASS | 1058 |
| `probe-base` | `tls_certificates` | PASS | 69 |
| `probe-head` | `baseline_connect_refusal` | PASS | 15 |
| `probe-head` | `cleanup` | PASS | 9 |
| `probe-head` | `detached_process_cleanup` | PASS | 72 |
| `probe-head` | `direct_egress_containment` | PASS | 15 |
| `probe-head` | `inotify_canary` | PASS | 7 |
| `probe-head` | `kernel_and_seccomp` | PASS | 2 |
| `probe-head` | `monitor_isolation` | PASS | 12 |
| `probe-head` | `node_fetch_http` | PASS | 52 |
| `probe-head` | `node_fetch_https` | PASS | 60 |
| `probe-head` | `node_http` | PASS | 31 |
| `probe-head` | `node_https` | PASS | 40 |
| `probe-head` | `node_https_untrusted_ca` | PASS | 38 |
| `probe-head` | `node_https_wrong_hostname` | PASS | 38 |
| `probe-head` | `node_nonroot_startup` | PASS | 19 |
| `probe-head` | `plan_artifact` | PASS | 162 |
| `probe-head` | `proxy_start` | PASS | 0 |
| `probe-head` | `python_http` | PASS | 41 |
| `probe-head` | `python_https` | PASS | 33 |
| `probe-head` | `python_https_untrusted_ca` | PASS | 171 |
| `probe-head` | `python_https_wrong_hostname` | PASS | 33 |
| `probe-head` | `resource_limits_and_no_new_privs` | PASS | 87 |
| `probe-head` | `setup` | PASS | 0 |
| `probe-head` | `strace_root` | PASS | 8 |
| `probe-head` | `strace_root_monitor_unprivileged` | PASS | 59 |
| `probe-head` | `strace_unprivileged` | PASS | 30 |
| `probe-head` | `timeout_cleanup` | PASS | 1057 |
| `probe-head` | `tls_certificates` | PASS | 94 |
| `probe-verify` | `base_artifact_and_tests` | PASS | 197 |
| `probe-verify` | `emit_annotations` | PASS | 0 |
| `probe-verify` | `head_artifact_and_tests` | PASS | 161 |
| `probe-verify` | `kernel_and_seccomp` | PASS | 31 |
| `probe-verify` | `plan_artifact` | PASS | 169 |

### 10. Design decisions after Probe v2

- Keep the four-VM DAG and use automatic PR runs as the primary workflow.
- Enable local-CA TLS inspection by default, enable Node environment proxies, and handle both plain HTTP and TLS inside CONNECT tunnels.
- Enable inotify and root-owned strace monitoring by default, while retaining the root monitor boundary.
- Explicitly apply `no_new_privs` and the verified resource limits to every target.

**Not covered by Probe v2:** the combined production harness running all monitors and limits together, `RLIMIT_AS`, custom seccomp filters, `REQUESTS_CA_BUNDLE`, live MCP handshakes, directory-layout configuration, `x86_64`, and DNS, UDP, or IPv6 egress. These remain integration checks for the actual implementation.
