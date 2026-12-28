# agent-security

The Go control planes that enforce the agent sandbox policy, kept separate from
the repositories that deploy them.

- `services/agent-broker/` — the spec 30 validator and publisher: patch intake,
  policy enforcement, verified commit bundles, and draft PR publication. Its embedded
  seven-repository registry (`policy/repos.yaml`, spec 35) is the single source for served
  and patchable repositories, path globs, and PR blast-radius text.

## Layout

Each service is an independent Go module. There is no `go.work`; build and test
each module explicitly.

```bash
cd services/agent-broker
go vet ./...
go test ./...
go test ./test/redteam -run 'TestRedTeam|TestCorpusCompleteness' -v
```

## Security boundary

This repository holds the code that enforces the agent policy. It is deliberately
outside the agent's writable loop: it is not in the embedded repository registry
(`policy/repos.yaml`, served at `GET /v1/policy`) and the agent's GitHub App installation
must not include it. The `agent-installation-scope` check in `homelab-cluster` asserts
the installation equals the exact seven allowed repositories and excludes this one.

Images are published only from reviewed `main`; deployments pin digests, never tags.

## License

MIT. See `LICENSE`.

CI bootstrap check.
