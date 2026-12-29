# ThreatFlux Atlassian

[![crates.io](https://img.shields.io/crates/v/threatflux-atlassian-sdk.svg)](https://crates.io/crates/threatflux-atlassian-sdk)
[![docs.rs](https://docs.rs/threatflux-atlassian-sdk/badge.svg)](https://docs.rs/threatflux-atlassian-sdk)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.97.1-orange.svg)](https://www.rust-lang.org)
[![CI](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/ci.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/ci.yml)
[![Security](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/security.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/security.yml)
[![Docs contract](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/docs.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/docs.yml)

A Rust workspace for Jira Cloud automation: a reusable REST SDK, an operator CLI, and a config-driven GitHub Action.
The SDK is the primary library surface; the CLI and Action build on it.

> [!IMPORTANT]
> This independent, community-maintained project is not affiliated with, endorsed by, or sponsored by Atlassian.

> [!WARNING]
> The `remote` API is **not usable with Atlassian's current Rovo MCP service**. It targets
> `https://mcp.atlassian.com/v1/sse`, which Atlassian stopped supporting after June 30, 2026. Atlassian now documents
> a Streamable HTTP endpoint and a different authorization flow. See [Remote MCP status](#remote-mcp-status) and
> [Atlassian's migration notice](https://support.atlassian.com/atlassian-rovo-mcp-server/docs/configuring-oauth-2-1/).

## Choose a Surface

| Surface | Package | Use it for | Status |
| --- | --- | --- | --- |
| Rust SDK | [`threatflux-atlassian-sdk`](crates/threatflux-atlassian-sdk/) | Direct Jira Cloud REST API v2 integrations | Supported path |
| CLI | [`threatflux-atlassian-cli`](crates/threatflux-atlassian-cli/) | Operator-driven Jira workflows | Built on the direct SDK |
| GitHub Action | [`threatflux-atlassian-action`](crates/threatflux-atlassian-action/) | Event-to-Jira automation from committed rules | Built on the direct SDK |
| Legacy Remote MCP module | `AtlassianRemoteClient` | API evaluation and migration work only | Incompatible with the current Atlassian endpoint |

The direct SDK covers issue retrieval, creation and field updates; comments; assignments; issue links; attachments;
changelogs; workflow transitions; JQL search; projects; users; and field discovery. It does not claim complete
coverage of Jira, Confluence, Compass, Jira Software, or Jira Service Management.

## Installation

Install the latest published [SDK crate](https://crates.io/crates/threatflux-atlassian-sdk):

```bash
cargo add threatflux-atlassian-sdk
cargo add tokio --features macros,rt-multi-thread
```

Current `main` declares Rust 1.97.1 as its minimum supported Rust version (MSRV). See
[Version and release channels](#version-and-release-channels) before using a Git tag as a package version.

## Quickstart

Create an Atlassian API token for an account that has only the Jira permissions your integration needs, then export:

```bash
export JIRA_URL="https://your-domain.atlassian.net"
export JIRA_USERNAME="you@example.com"
export JIRA_API_TOKEN="your-api-token"
```

<!-- BEGIN QUICKSTART -->
```rust
use threatflux_atlassian_sdk::AtlassianClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = AtlassianClient::from_env()?;
    let issue = client.get_issue("KAN-123").await?;
    println!("{}: {}", issue.key, issue.fields.summary);
    Ok(())
}
```
<!-- END QUICKSTART -->

The same source is compiled as [`quickstart.rs`](crates/threatflux-atlassian-sdk/examples/quickstart.rs):

```bash
cargo run -p threatflux-atlassian-sdk --example quickstart
```

`AtlassianClient` sends Basic authentication using the account email and API token to the REST APIs under
`JIRA_URL`. OAuth access tokens, service account tokens and API tokens with scopes work as well; see the
[SDK configuration reference](docs/SDK_CONFIGURATION.md#bearer-tokens-and-the-api-gateway). Atlassian recommends this form of authentication for personal scripts, bots, and other ad-hoc calls; review
their [Basic auth guidance](https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/) before
shipping a distributable integration.

## Search and Project Listing

`search_issues`, `get_project_issues` and `get_projects` keep their offset-shaped signatures and run on Jira's current
routes. Atlassian removed `GET /rest/api/2/search` and deprecated `GET /rest/api/2/project`, so on Jira Cloud the SDK
walks `POST /rest/api/2/search/jql` and `GET /rest/api/2/project/search` instead. Three differences are worth planning
for:

- `start_at` costs what it skips, because the search endpoint pages by token only;
- `total` is exact when the results reach the last match, and Jira's approximate count otherwise;
- a query needs a search restriction, so `ORDER BY created DESC` on its own is refused.

For new code prefer `search_jql`, `search_cursor` and `search_projects`, which expose the pages directly. A Data Center
host admitted through `JIRA_HOST_POLICY=allowlist:<host>` is still asked through the older routes, which Data Center
serves. See Atlassian's [issue-search reference](https://developer.atlassian.com/cloud/jira/platform/rest/v2/api-group-issue-search/)
and [project endpoint deprecation notice](https://developer.atlassian.com/cloud/jira/platform/deprecation-notice-removal-of-get-filters-and-get-all-projects/).

## Configuration and Operational Behavior

<!-- BEGIN ENV_VARS -->
| Setting | Default | Behavior |
| --- | --- | --- |
| `JIRA_URL` | Required | Jira site URL. HTTPS is required unconditionally; nothing in the environment can relax it. |
| `JIRA_USERNAME` | Required | Atlassian account email used in the Basic auth header. |
| `JIRA_API_TOKEN` | Required | Atlassian API token; never use the account password. |
| `JIRA_AUTH_SCHEME` | `basic` | `bearer` sends `JIRA_API_TOKEN` as a bearer token and needs no `JIRA_USERNAME`. |
| `JIRA_TIMEOUT` | `60` seconds | Whole-request timeout. Invalid values return a configuration error. |
| `JIRA_HOST_POLICY` | `atlassian-cloud` | Where the credential may be sent: `atlassian-cloud`, or `allowlist:<host>[,<host>]` for Data Center. The `loopback` token is refused. |
| `JIRA_VERIFY_SSL` | `true` | Read only in order to refuse a downgrade: a value meaning *disabled* (`false`, `0`, `no`, `off`) is a hard configuration error. |
| `JIRA_MAX_RETRIES` | `3` | Maximum automatic retries for transient Jira REST read failures. Use `0` to disable. |
<!-- END ENV_VARS -->

Neither the transport scheme requirement nor certificate verification is relaxable from the environment:

- **HTTPS is required regardless of `JIRA_VERIFY_SSL`.** `verify_ssl` is certificate verification and nothing else; it
  never gates the scheme. The only `http://` destination the SDK admits is a literal loopback address under
  `HostPolicy::Loopback`, which is reachable from a code call and never from the environment — `JIRA_HOST_POLICY`
  refuses the `loopback` token outright.
- **`JIRA_VERIFY_SSL=false` is a configuration error, not a downgrade.** Certificate verification is turned off only by
  `AtlassianConfigBuilder::verify_ssl(false)` in code, and only for an `https://` URL.
- **There is no `JIRA_CERT_PATH`.** An extra trust root can vouch for whatever host the same environment chose with
  `JIRA_URL`, so adding one is a code call (`AtlassianConfig::with_cert_path`) or a CLI flag (`--cert-path`), never an
  environment variable. A still-exported `JIRA_CERT_PATH` is ignored rather than refused.

The host policy bounds the scheme, not the set of hosts an environment can name: `JIRA_HOST_POLICY` refuses only the
literal `loopback` token, so `allowlist:<any-host>` is accepted and an environment an attacker can write twice can point
the credential at an arbitrary `https` host of its choosing.
The default policy is therefore a safe default, not a containment boundary against a hostile environment — an
operator's own Data Center deployment is indistinguishable from an attacker's. Pin `JIRA_HOST_POLICY` wherever the API
token is pinned and keep it out of workflow-settable inputs.

The direct client uses rustls and intentionally disables system proxy discovery with `reqwest::ClientBuilder::no_proxy`;
`HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` are therefore not used. Encrypted credential and env-file inputs are also
supported. See the [SDK configuration reference](docs/SDK_CONFIGURATION.md) for precedence, encrypted variable names,
TLS details, retry semantics, and logging caveats.

## Remote MCP Status

`AtlassianRemoteClient` is retained as an experimental legacy surface so existing users can assess migration work. Do
not select the `remote` feature expecting a working connection to today's Atlassian Rovo MCP service:

- it hard-codes the retired `/v1/sse` endpoint and sends a single JSON-RPC `POST` rather than implementing the current
  Streamable HTTP transport;
- it generates an authorization URL, but does not start a local callback server or open a browser;
- callers must capture the authorization `code` and `state`, then call `complete_auth` themselves;
- access and refresh tokens are held only in memory, are not persisted, and refresh is not automatic;
- Jira, Confluence, and Compass convenience methods construct proposed JSON-RPC payloads but are not verified against
  the current Atlassian service.

Follow Atlassian's [current Rovo MCP setup documentation](https://support.atlassian.com/atlassian-rovo-mcp-server/docs/getting-started-with-the-atlassian-remote-mcp-server/)
for a supported MCP client. The direct Jira REST client is the supported path in this crate.

## CLI

Install the latest published [CLI crate](https://crates.io/crates/threatflux-atlassian-cli):

```bash
cargo install --locked threatflux-atlassian-cli
tflux-atlassian --help
```

Prebuilt binaries are available separately from [GitHub Releases](https://github.com/ThreatFlux/threatflux-atlassian/releases).

Common commands include:

```bash
tflux-atlassian profile
tflux-atlassian issue-get KAN-123
tflux-atlassian issue-search --jql "project = KAN ORDER BY created DESC" --limit 10
tflux-atlassian issue-comment-add KAN-123 --body-file ./review.md
tflux-atlassian issue-transition KAN-123 --status "In Progress"
```

`issue-search`, `project-issues`, and `projects-list` run on Jira's current endpoints. See
[Search and Project Listing](#search-and-project-listing) for what `--start` and `total` mean there.

See the [CLI README](crates/threatflux-atlassian-cli/README.md) and [usage guide](docs/USAGE.md) for all operator
commands and secret-handling options.

## GitHub Action

The Docker action evaluates a committed rules file against the GitHub issue event, deduplicates matching work, and can
create a Jira issue through the direct SDK. Deduplication walks `client.search_cursor` against
`POST /rest/api/3/search/jql`, and issue creation uses the v3 issue endpoint.

Keep credentials in repository or organization secrets and pin the action to a reviewed full commit SHA in production:

```yaml
- uses: ThreatFlux/threatflux-atlassian@<full-commit-sha>
  with:
    config-path: .github/threatflux/jira-automation.yml
  env:
    JIRA_BASE_URL: ${{ vars.JIRA_BASE_URL }}
    JIRA_EMAIL: ${{ vars.JIRA_EMAIL }}
    JIRA_API_TOKEN: ${{ secrets.JIRA_API_TOKEN }}
```

Start with the [example rules](examples/github-automation/dependabot-high.yml), the
[consumer workflow](examples/workflows/dependabot-jira-issues.yml), and the
[Action crate README](crates/threatflux-atlassian-action/README.md).

## Features

The SDK's default `full` feature enables `direct`, `remote`, and `encrypted-env`.
`encrypted-env` includes FluxEncrypt and encrypted credential support; disabling
default features removes that dependency path. `direct`, `remote`, and
`ssl-verification` remain compatibility markers that do not gate modules, and
`ssl-verification` does not control runtime certificate verification. See the
[SDK feature table](crates/threatflux-atlassian-sdk/README.md#feature-flags) for the
complete feature contract.

## Documentation

- [SDK README](crates/threatflux-atlassian-sdk/README.md) — SDK-first onboarding and API boundaries
- [SDK configuration reference](docs/SDK_CONFIGURATION.md) — auth, environment precedence, TLS, retries, and secrets
- [Usage guide](docs/USAGE.md) — SDK examples, CLI commands, and GitHub Action configuration
- [API documentation](https://docs.rs/threatflux-atlassian-sdk) — public Rust types and methods
- [README standards](docs/README_STANDARDS.md) — repository documentation conventions
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## Version and Release Channels

[Crates.io](https://crates.io/crates/threatflux-atlassian-sdk) is the Rust package channel; let `cargo add` and
`cargo install` resolve the latest compatible published packages. [GitHub Releases](https://github.com/ThreatFlux/threatflux-atlassian/releases)
is a separate source and binary-artifact channel. A release tag can differ from the Cargo package versions embedded in
that source, so inspect the tagged `Cargo.toml` or `cargo metadata` output before treating a tag as a crate version.

For source dependencies, pin a reviewed full commit SHA. For release binaries, verify the adjacent SHA-256 file before
use.

## Development

```bash
make dev-setup
make docs-check
make ci
```

The workspace pins Rust 1.101.0 for development and CI while checking the 1.97.1 MSRV separately. See
[`Makefile`](Makefile) for focused formatting, lint, test, feature, rustdoc, security, and packaging targets.
The [modernization record](docs/MODERNIZATION.md) documents verified versions,
compatibility, and validation for the October 2026 update.

## Security

Do not log `AtlassianConfig`, OAuth token values, Jira error bodies, or decrypted environment files. Keep TLS verification
enabled, use least-privilege accounts and revocable API tokens, and implement application-level backoff for rate limits
and transient failures. Report vulnerabilities privately according to [SECURITY.md](SECURITY.md).

## License

Licensed under the [MIT License](LICENSE).
