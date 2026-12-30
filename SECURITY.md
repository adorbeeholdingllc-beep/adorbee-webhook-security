# Security Policy

## Reporting a vulnerability

Please do not report security vulnerabilities in public issues. Contact the repository owner privately through the contact details on the GitHub profile and include:

- A description of the issue and its potential impact.
- Steps to reproduce, proof-of-concept code, and affected versions where safe to share.
- Any suggested mitigation.

Do not include real secrets, customer data, or production payloads in a report.

## Important deployment guidance

- Use a cryptographically random secret with at least 32 UTF-8 bytes.
- Keep the exact raw request body. Parsing and re-serializing JSON changes the bytes and invalidates the signature.
- Use HTTPS between the sender and receiver.
- Use a shared, atomic replay store in production. The included in-memory store is for development and tests only.
- Keep replay keys scoped by endpoint or integration.
- Rotate compromised secrets and avoid logging secrets or full sensitive payloads.
- Apply request-size limits and rate limits at the HTTP server or gateway layer.

This package implements a documented generic HMAC format. It is not a drop-in replacement for provider-specific verification libraries. Follow each provider's official webhook verification specification.
