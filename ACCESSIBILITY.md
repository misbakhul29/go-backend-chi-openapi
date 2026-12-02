# Accessibility Statement

**go-backend-chi-openapi** is committed to ensuring that its web-facing surfaces, API documentation, and developer experience are accessible to everyone, including people using assistive technologies. We aim to align our built-in web interfaces with **WCAG 2.1 Level AA** guidelines.

---

## Scope

This policy covers the user-facing and developer-facing interfaces included in this repository:

- **Embedded Landing Page** (`/`): Served from `pkg/landing/landing.html`.
- **Interactive API Documentation** (`/api/v1/docs`): Served via bundled Swagger UI assets in `pkg/swagger/`.
- **API Error & Localization Experience**: Structured JSON error responses (`pkg/httpx/response.go`) with bilingual translations (`EN` and `ID` in `pkg/errs/translations.go`).

---

## Measures Implemented

We maintain the following practices in the repository's web and API surfaces:

- **Semantic Markup & Language Metadata**: Explicit `<html lang="en">` declarations and responsive `<meta name="viewport">` configuration on both `/` and `/api/v1/docs`.
- **Keyboard Navigation & Focus Visibility**: Clear `:focus-visible` focus rings on interactive links and buttons in `pkg/landing/landing.html`.
- **Contrast & Readability**: High-contrast color tokens and readable typography (`font-sans` / `font-mono` stacks) on the landing page, plus custom contrast styling in `pkg/swagger/swagger-ui-custom.css`.
- **Structured, Screen-Reader-Friendly API Errors**: Predictable error payloads containing `code`, localized `message`, optional `details`, and `request_id` to help API consumers surface clear feedback to end users.

---

## Known Limitations

- **Third-Party Swagger UI**: `/api/v1/docs` embeds upstream Swagger UI assets (`pkg/swagger/swagger-ui-bundle.js`, `pkg/swagger/swagger-ui.css`). Certain complex interactive widgets within Swagger UI depend on upstream accessibility support.
- **Workaround**: The bundled OpenAPI specification (`api/openapi/v1/generated/_bundled.yaml`) is served directly alongside the UI so developers can inspect the contract with any preferred accessible editor or OpenAPI client.

---

## Feedback & Reporting Issues

If you encounter an accessibility barrier in the landing page, Swagger UI, or documentation, please let us know so we can investigate and improve it:

- **GitHub Issues**: [Open an accessibility issue](https://github.com/misbakhul29/go-backend-chi-openapi/issues)
- **Email**: `misbakhul2904@gmail.com`

When reporting an issue, please include:

1. The URL or endpoint affected (for example, `/` or `/api/v1/docs`).
2. A description of the barrier and steps to reproduce it.
3. The browser, operating system, and assistive technology (if applicable) you are using.

We aim to acknowledge accessibility reports within **3–5 business days** and address confirmed issues as part of regular maintenance on `master`.
