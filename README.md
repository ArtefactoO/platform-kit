# platform-kit

[![CI](https://github.com/ArtefactoO/platform-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/ArtefactoO/platform-kit/actions/workflows/ci.yml)

Go packages for HTTP services using `net/http`. Trace an API error back to a log entry, prevent two writers from overwriting each other, or record an authenticated change in a PostgreSQL transaction.

## Install

Use **Go 1.26 or later**. From your application's module directory, add the package you need.

```sh
go get github.com/ArtefactoO/platform-kit/auth@latest
```

All packages share one module version. Update them together with this command.

```sh
go get github.com/ArtefactoO/platform-kit@latest
```

Go resolves `@latest` to a release and records a concrete version in `go.mod`. Run the command again when you want to upgrade. To reproduce a build, use a specific version such as `@v0.1.0`. See [Go version queries](https://go.dev/ref/mod#version-queries) and the [latest GitHub release](https://github.com/ArtefactoO/platform-kit/releases/latest).

## Try a conflicting update

Run the [in-memory example](examples/service/main.go) directly from the published module. It uses `httptest` and needs no database or running server.

```sh
go run github.com/ArtefactoO/platform-kit/examples/service@latest
```

From a checkout, use `go run ./examples/service` to run the local code. The example reads the message once and uses the returned ETag for two writes. Only the first write succeeds.

```mermaid
sequenceDiagram
    participant A as Client
    participant S as Message handler
    A->>S: GET /message
    S-->>A: 200, ETag "1"
    A->>S: PUT /message, If-Match "1"
    S-->>A: 204, saved as revision 2
    A->>S: PUT /message, If-Match "1"
    S-->>A: 412, precondition_failed
```

Find the `request_id` in the 412 response and match it to the JSON log for the failed write. The [OpenAPI document](examples/service/openapi.yaml) describes both routes. The [concurrent writer test](examples/service/main_test.go) checks that exactly one writer wins.

## Package guides

- [requestid](docs/guides/requestid.md) links the response header to the request context and log entry.
- [logging](docs/guides/logging.md) writes JSON logs and masks sensitive fields.
- [problem](docs/guides/problem.md) returns RFC 9457 errors with a machine-readable code.
- [revision](docs/guides/revision.md) checks preconditions for creates, updates and deletes.
- [auth](docs/guides/auth.md) handles OIDC, browser sessions, API keys and a [backup administrator](docs/guides/auth.md#local-administrator).
- [audit](docs/guides/audit.md) records who changed a resource and which fields changed.
- [audit/postgres](docs/guides/audit-postgres.md) writes the event in the same transaction as the change.

The application supplies storage for login attempts, sessions and keys. It also decides which operations each actor can perform. The [local login example](auth/local_example_test.go) uses an in-memory store and a generated password.

## Development

Start with the [code map](docs/CODEMAP.md) and [repository instructions](AGENTS.md). Run these checks from the repository root.

```sh
go mod tidy -diff
go vet ./...
go test -race ./...
./scripts/peek sync
./scripts/peek check
./scripts/poke contract --config poke.toml --out .artifacts/contract
```

The `peek` and `poke` wrappers check GitHub for the latest stable release on every invocation. They verify the archive checksum before caching each version. For offline use, set `PEEK_VERSION` or `POKE_VERSION` to an already cached tag.

To install the pre-commit hook and the merge driver for the generated code map, run these commands once per clone.

```sh
./scripts/peek install-hooks
git config merge.peek-codemap.driver './scripts/peek merge-codemap %O %A %B'
```

Open a pull request against `main` with a [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) title. [CI](.github/workflows/ci.yml) tests Go 1.26 and 1.27, checks formatting and dependencies, and validates the documentation. `poke contract` compares methods and paths. Go tests check response behavior.

## Publish a release

Once CI passes on `main`, push a new stable `vX.Y.Z` tag pointing to the tested commit. The current module path supports major versions 0 and 1. Published version tags are immutable.

The tag makes the version available to Go. The [release workflow](.github/workflows/release.yml) checks the tagged commit's ancestry and module path, downloads that version from the public Go proxy, and checks `@latest` before creating the GitHub release with generated notes.

If the proxy is slow to index the tag, the workflow retries. To resume, open **Actions → Release → Run workflow**, select `main` and enter the existing tag. A rerun preserves an already published release.

[MIT license](LICENSE)
