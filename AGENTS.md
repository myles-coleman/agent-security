# AGENTS.md — agent-security

Guidance for AI coding agents working in this repository.

## Layout

- `services/agent-broker/` — the validator and publisher module
  (`github.com/myles-coleman/agent-security/services/agent-broker`).
- `.github/workflows/` — CI, image publication, lockfile verification, and the
  repository settings gate.

There is **no `go.work`**. Each module is built and tested explicitly so the
workspace cannot break Docker build contexts or Renovate's `gomod` manager.

## Commands

```bash
cd services/agent-broker
go vet ./...
go test ./...
go test ./test/redteam -run 'TestRedTeam|TestCorpusCompleteness' -v
```

## Conventions

- Conventional commits.
- GitHub Actions are pinned through `.github/workflows/actions.lock`. After any
  `uses:` change run `gh actions-lock` from the repository root and commit the
  regenerated file. Never edit `actions.lock` by hand.
- Pull-request jobs are secret-free and declare `contents: read`. Only pushes to
  `main` may receive `packages: write`.
- Do not change `services/agent-broker/policy/repos.yaml` (the embedded seven-repository
  registry and validator policy) without an explicit policy review.
- Do not add write credentials for the agent's GitHub App to this repository.
  This repository is outside the agent's writable loop.
- CI feedback stays read-only and broker-mediated: the sandbox never receives a GitHub
  token. New CI/update endpoints must scope by the mTLS sandbox UID and agent ref and
  keep GitHub credentials in the publisher.
