# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Security Design

`mcpscope` is a **100% local-first** debugging tool:

- Captured JSON-RPC / SSE traffic never leaves your machine unless you explicitly replay a request to an upstream URL.
- Built-in `SecretLeakRule` redacts detected credentials in diagnostic summaries so secrets are not echoed in plain text into CI logs.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities via [GitHub Private Vulnerability Reporting](https://github.com/ProstoAndriuha/mcpscope/security/advisories/new). Include:

1. A clear description of the vulnerability and potential impact.
2. Steps to reproduce or a minimal proof of concept.
3. Any suggested mitigation if known.

We aim to acknowledge reports within 48 hours and provide a fix or remediation plan promptly.
