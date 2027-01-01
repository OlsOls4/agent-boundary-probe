# Contributing (lite)

Thank you for looking at Agent-Boundary.

- Keep the Check copy-pasteable: regenerate `.chainguard/ci.yaml` with `make ci-yaml` after changing `agent_boundary/`.
- Never introduce the Unicode em-dash character (U+2014).
- Canaries must stay obviously fake (documented `abndry` / `AKIAABNDRY` / `ghp_00abndry` prefixes). No real secrets, ever.
- Prefer failing closed. Partial coverage must not be labelled as a clean pass.
- Run `make test` before opening a PR.
- Do not merge to `main` for a "best save" outside hackathon week.
