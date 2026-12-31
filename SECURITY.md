# Security Policy

## Supported Versions

| Release line | Status |
| --- | --- |
| Latest published release | Supported |
| `main` | Development; fixes target the next release |
| Older releases | Unsupported |

Upgrade to the latest published release before requesting a backport. Security fixes ordinarily land on `main` and in
the next release; maintainers will announce any exceptional older-line support explicitly.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

### How to Report

1. **Email**: Send details to security@threatflux.ai
2. **GitHub Security Advisories**: Use the [Security tab](https://github.com/ThreatFlux/threatflux-atlassian/security/advisories) to report privately

### What to Include

- Type of vulnerability
- Full paths of affected source files
- Location of affected code (tag/branch/commit or direct URL)
- Step-by-step reproduction instructions
- Proof-of-concept or exploit code (if possible)
- Impact assessment

### Response Timeline

- **Initial Response**: Within 48 hours
- **Status Update**: Within 5 business days
- **Resolution Target**: Within 90 days (complexity dependent)

### What to Expect

1. Acknowledgment of your report
2. Assessment of the vulnerability
3. Development of a fix
4. Coordinated disclosure

### Safe Harbor

We consider security research conducted in good faith to be authorized. We will not pursue legal action against researchers who:

- Make good faith efforts to avoid privacy violations
- Avoid data destruction or service disruption
- Report vulnerabilities promptly
- Allow reasonable time for remediation before disclosure

## Security Measures

### Dependencies

- Regular dependency audits with `cargo audit`
- Automated updates via Dependabot
- License compliance with `cargo deny`

### Code Quality

- Static analysis with Clippy (pedantic + nursery)
- Automated workspace, documentation, and feature checks
- Contributor and maintainer review is expected before changes are merged

### CI/CD Security

- Pinned GitHub Action versions (SHA)
- Secret scanning with TruffleHog and Gitleaks
- SBOM generation for releases
- Container image signing

## Security Features

This project contains security-relevant capabilities:

- Jira automation against production Atlassian Cloud tenants
- API-token based authentication flows
- OAuth 2.0 (3LO) code exchange and token refresh
- Encrypted credential and env-file inputs through FluxEncrypt

The direct SDK sends an Atlassian account email and API token with Basic authentication. Use a least-privilege account,
rotate tokens, and keep certificate verification enabled. `AtlassianConfig` cannot be serialized, and its `Debug` output
redacts the token. By default neither an error nor the log carries text from a response body. A caller that opts in through
`DiagnosticsPolicy` gets that text in the returned error, and `create_issue` and `health_check` also log Jira's error
messages then.

OAuth access tokens, refresh tokens and the client secret are held in memory only and redacted from `Debug` output.
Storing them safely between runs is up to the application.

## Acknowledgments

We thank the following security researchers for responsibly disclosing vulnerabilities:

*None yet - be the first!*
