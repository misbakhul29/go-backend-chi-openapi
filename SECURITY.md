# Security Policy

## Supported Versions

Security updates are actively applied to the `master` branch and the current API `v1` (`1.0.x`) baseline.

| Version  | Supported          |
| -------- | ------------------ |
| `master` | :white_check_mark: |
| `1.0.x`  | :white_check_mark: |
| `< 1.0`  | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability in **go-backend-chi-openapi**, please **do not** report it through public GitHub issues, pull requests, or discussions.

### Where to Report

Report vulnerabilities privately through one of the following channels:

1. **GitHub Security Advisories (Preferred)**: Open a private advisory at [Security Advisories](https://github.com/misbakhul29/go-backend-chi-openapi/security/advisories/new).
2. **Email**: Send details to `misbakhul2904@gmail.com` with `[SECURITY]` in the subject line.

### What to Include

To help us triage and reproduce the issue quickly, please include:

- The affected package, endpoint, or feature (for example: JWT/session validation, OAuth2/SAML SSO, MFA/TOTP, RBAC `x-permission`, `pkg/security` encryption, or rate limiting).
- Step-by-step reproduction instructions or a minimal proof-of-concept.
- Potential impact and any suggested remediation.

### Response & Disclosure Process

- **Acknowledgment**: You can expect an initial response within **48–72 hours**.
- **Updates**: We will provide status updates at least once every **5–7 days** during investigation and remediation.
- **If Accepted**: We will develop and test a fix (including regression tests where applicable), coordinate disclosure with you, and publish the patch on `master`.
- **If Declined**: We will explain why the report is considered out of scope, not reproducible, or not a security vulnerability.

## Deployment Security Notes

When running this template in production (`NODE_ENV=production`):

- Always override the default `JWT_SECRET` and `ENCRYPTION_KEY` values in your environment (see `config/env.go`).
- Never commit `.env` files or secrets to the repository.
- Run PostgreSQL (`sslmode=require` in production), Redis, and RabbitMQ on private networks with strong authentication enabled.
