# platform-kit

Start with the [code map](docs/CODEMAP.md) and [usage guide](README.md).
Before adding a type or helper, check the map and reuse existing code.

- Keep packages independently usable with standard Go types. Keep authorization
  policy, transaction ownership and domain models in the caller.
- Use only public, synthetic examples. Never include private endpoints, real
  credentials, request bodies, raw provider errors or personal data in logs.
- Test rejected requests and storage failures as well as successful calls.
  Preserve the caller's HTTP capabilities and atomic write boundaries.
- Keep justified `sec-ok` and `arch-ok` exceptions scoped to the checked line.
- Keep the example's Go routes and [OpenAPI document](examples/service/openapi.yaml)
  in sync. The contract check covers route inventory, not response semantics.

Before committing, format changed files with gofmt and run:

```sh
go mod tidy -diff
go vet ./...
go test -race ./...
./scripts/peek sync
./scripts/peek check
./scripts/poke contract --config poke.toml --out .artifacts/contract
```

Commit the regenerated map with the source changes. Use a pull request for main.
