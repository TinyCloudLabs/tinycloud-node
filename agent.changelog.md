# Agent Changelog

Track changes to agent-facing development guidance for TinyCloud Node. Add a concise entry when
`agent.dev.md` or related agent workflow expectations change.

## 2026-12-21

- Added `scripts/code-ctx` for syntax-aware code navigation (outline, body, refs, context, stdio
  MCP) and a Claude Code reminder hook that suggests it for code-symbol searches. See "Code
  Navigation" in `AGENTS.md`.
- CI: `code-ctx.yml` smoke-tests the generated copy (syntax, index and queries on this
  repository, MCP handshake, reminder hook) on pull requests that change it.

## 2026-11-20

- CI: Docker Container and Release cancel superseded PR runs. All PR workflows
  that also handle non-PR events now isolate those events by run ID, preserving
  pending as well as running main, tag, release and manual runs.
- Cargo-dist leaves the customized Release workflow intact (`allow-dirty = ["ci"]`).
  Dist upgrades now require a manual release.yml update; explicit CI regeneration
  must reapply its PR-only concurrency block.

## 2026-10-17

- Added the TC-887 native at-rest harness (`scripts/at-rest-harness/`): a real node on native
  PostgreSQL + MinIO, green storage-reach checks, and RED checks for plaintext at rest.

## 2026-05-17

- Added initial agent development notes covering project context, related repositories, build and
  testing expectations, debugging guidance, and additional repo-specific operating context. Tracked
  in TC-1389.
- Added release-plz guidance requiring release-worthy changes to use conventional PR titles or merge
  commits and to verify that generated release PR changelogs include the intended change.
