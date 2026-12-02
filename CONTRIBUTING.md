# Contributing to go-backend-chi-openapi

Thank you for considering contributing to **go-backend-chi-openapi**! Whether you are fixing a bug, improving documentation, adding tests, or proposing a new feature, your contributions are welcome.

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md). All contributions are licensed under the project's [MIT License](LICENSE).

---

## Ways to Contribute

- **Report Bugs**: Open an issue with a clear description, reproduction steps, Go version, expected vs. actual behavior, and relevant logs (redact any secrets).
- **Suggest Enhancements**: Open an issue describing the problem you are trying to solve, the proposed API or architectural change, and why it fits this template.
- **Improve Documentation**: Clarify setup steps, update examples in [README.md](README.md), or add Go doc comments to exported types and functions.
- **Submit Pull Requests**: Fix bugs, expand test coverage, or implement new modules following the conventions below.

---

## Development Setup

### Prerequisites

- **Go**: `1.26.6` or newer (see [go.mod](go.mod))
- **PostgreSQL**: Primary relational database (used with GORM and Goose migrations)
- **Redis**: Used for per-IP/operation rate limiting and caching
- **RabbitMQ**: Used for event/audit messaging
- **Optional**: [`air`](https://github.com/air-verse/air) for live reload during development (configured via [.air.toml](.air.toml))

### 1. Fork and Clone

```bash
git clone https://github.com/<your-username>/go-backend-chi-openapi.git
cd go-backend-chi-openapi
git remote add upstream https://github.com/misbakhul29/go-backend-chi-openapi.git
```

### 2. Environment Configuration

`config/env.go` is the **single source of truth** for environment variables, defaults, and mandatory startup checks.

Generate `.env` and `.env.example` from `config/env.go`:

```bash
go run ./cmd/gen-env
```

Pass `-force` if `.env` already exists and you want to regenerate it:

```bash
go run ./cmd/gen-env -force
```

> **Note**: Never commit your `.env` file or real credentials. Only commit `.env.example` when adding or changing configuration keys in `config/env.go`.

### 3. Database Migrations & Seeding

This project uses versioned SQL migrations managed by `cmd/migrate` (`pressly/goose`) rather than runtime `AutoMigrate`.

```bash
# Apply all pending migrations and seed default roles/permissions
go run ./cmd/migrate push

# Check applied vs. pending migrations
go run ./cmd/migrate status

# Seed registered roles and permissions manually
go run ./cmd/migrate seed
```

### 4. Run the Server

```bash
go run main.go
```

Or with live reload if `air` is installed:

```bash
air
```

By default, the server listens on port `8800`:

- Landing page: `http://localhost:8800/`
- Swagger UI: `http://localhost:8800/api/v1/docs`
- Prometheus metrics: `http://localhost:8800/metrics`
- System diagnostics: `http://localhost:8800/api/v1/status/system`

---

## Architecture & Coding Conventions

Please keep changes aligned with the project's core architectural patterns:

### 1. API Contract First (`api/openapi/v1/`)

API routes and request/response schemas are defined programmatically in Go:

1. Add or update schemas and path definitions under `api/openapi/v1/paths/<domain>/` (`schema.go` and `path.go`).
2. Register new schemas and paths in `api/openapi/v1/openapi.go`.
3. Regenerate the bundled OpenAPI YAML and Go server bindings:

   ```bash
   go run ./cmd/gen-api/v1
   ```

> **Do not edit** `api/openapi/v1/generated/_bundled.yaml` or `api/openapi/v1/generated/api.gen.go` by hand—always regenerate them with `cmd/gen-api/v1`.

### 2. Spec-Driven Security Policies (`pkg/security`)

Security, RBAC, rate limiting, and audit logging are resolved dynamically from OpenAPI operation metadata (`pkg/security/operation.go`):

- **Authentication**: Add `BearerAuth` to an operation's `Security` requirement to enforce JWT verification and active database `session` validation.
- **API Version**: Set `"x-api-version": "v1"` on operations.
- **RBAC (`x-permission`)**: Attach `"x-permission": map[string]string{"module": ..., "resource": ..., "action": ...}` (enforced as `<module>:<resource>:<action>`). Register new permission constants in `pkg/security/permissions.go` (`RegisteredPermissions`) so they are seeded automatically.
- **Rate Limiting (`x-rate-limit`)**: Configure `"x-rate-limit": map[string]int{"limit": 10, "window": 60}` (seconds). Routes without it default to 60 requests per 60 seconds per client IP and `operationID`.
- **Audit Logging (`x-audit`)**: Set `"x-audit": true` on sensitive endpoints to emit structured audit logs via `observer.Log`.

### 3. Layered Domain Modules (`internal/`)

Keep domain modules under `internal/<domain>/` separated into:

- **Handler**: Decodes and validates HTTP payloads, delegates to the service layer, and serializes responses/errors using `httpx.WriteJSON` and `httpx.WriteError`. Embed or wire new handlers into `Server` in `internal/server/handler.go` so `apiv1.ServerInterface` remains satisfied.
- **Service**: Implements business rules, manages database transactions with `db.WithTx`, and returns structured `*errs.DomainError` values.
- **Repository**: Encapsulates GORM queries and respects transaction-scoped `*gorm.DB` instances passed via `db.WithTx`.

### 4. Versioned SQL Migrations (`migrations/`)

When changing the database schema:

1. Create a new migration file:

   ```bash
   go run ./cmd/migrate make <migration_name>
   ```

2. Write reversible PostgreSQL DDL in both `-- +goose Up` and `-- +goose Down` blocks.
3. Keep GORM models in `pkg/db/models/` synchronized with your SQL schema.
4. Test both `push` and `rollback` locally before opening a PR.

### 5. Errors, Translations, and Observability

- **Errors**: Define reusable error codes and bilingual translations (`EN` and `ID`) in `pkg/errs/codes.go` and `pkg/errs/translations.go`.
- **Logging**: Use `observer.Log` (`log/slog`) with `context.Context` rather than `fmt.Println` or standard `log` so `trace_id`, `request_id`, `tenant_id`, and `user_id` fields attach automatically.
- **Configuration**: Whenever you modify `config/env.go`, regenerate `.env.example` with `go run ./cmd/gen-env -out .env.example -example=false -force` (to keep your local `.env` intact) or `go run ./cmd/gen-env -force`, and avoid committing personal `.env` overrides.

---

## Testing & Verification

Before pushing changes, ensure formatting, static checks, and tests pass:

```bash
# Format code
gofmt -w .

# Run static analysis
go vet ./...

# Run full test suite
go test ./...

# Run tests with race detector
go test -race ./...
```

### Testing Notes

- Most unit and integration tests use Go's standard `testing` package and in-memory SQLite (`gorm.io/driver/sqlite`) where applicable, so you can run `go test ./...` without external services for those suites.
- `config.LoadEnv()` skips mandatory variable panics when `NODE_ENV=test`.
- Security-critical changes (auth flows, token rotation, RBAC, encryption, multi-tenant isolation) should include targeted regression or adversarial tests following existing `*_test.go` / `*_adversarial_test.go` patterns.

---

## Branching, Commits & Pull Requests

### Branching

Create a topic branch from `master`:

```bash
git checkout master
git pull upstream master
git checkout -b feat/short-description
```

### Commit Messages

This repository follows [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<optional-scope>): <short imperative summary>
```

Common types used in this repo:

- `feat`: A new feature (e.g., `feat(auth): add device revocation endpoint`)
- `fix`: A bug fix (e.g., `fix(observer): deduplicate metric registration`)
- `refactor`: Code restructuring without behavior change
- `docs`: Documentation changes only
- `test`: Adding or updating tests
- `chore`: Dependency updates, formatting, or build tooling

### Pull Request Checklist

Before requesting a review, verify that:

- [ ] Your branch is up to date with `master` and changes are scoped cleanly to one concern.
- [ ] `gofmt -l .` produces no unformatted files, and `go vet ./...` passes.
- [ ] `go test ./...` passes, with new or updated tests covering your changes.
- [ ] If you modified `api/openapi/v1/`, both `_bundled.yaml` and `api.gen.go` are regenerated and included.
- [ ] If you modified `config/env.go`, `.env.example` is regenerated and included (and `.env` is **not** committed).
- [ ] Any new SQL migrations include both `-- +goose Up` and `-- +goose Down` statements.
- [ ] Your PR description clearly explains the **what**, **why**, and **how to test**.

---

## Security & Sensitive Issues

If you discover a security vulnerability (for example in authentication, session validation, JWT/encryption handling, or RBAC enforcement), please **do not** open a public issue with exploit details. Report it privately to the repository maintainer first so it can be assessed and patched responsibly.
