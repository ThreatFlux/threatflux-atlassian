# threatflux-atlassian-sdk

[![crates.io](https://img.shields.io/crates/v/threatflux-atlassian-sdk.svg)](https://crates.io/crates/threatflux-atlassian-sdk)
[![docs.rs](https://docs.rs/threatflux-atlassian-sdk/badge.svg)](https://docs.rs/threatflux-atlassian-sdk)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/ThreatFlux/threatflux-atlassian/blob/main/LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.97.1-orange.svg)](https://www.rust-lang.org)
[![CI](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/ci.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/ci.yml)
[![Security](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/security.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-atlassian/actions/workflows/security.yml)

An async Rust client for Jira, Jira Software, Jira Service Management and Confluence Cloud. The crate provides typed
models, environment-driven configuration, and helpers used by the ThreatFlux Atlassian CLI and GitHub Action.

> [!IMPORTANT]
> This independent project is not affiliated with, endorsed by, or sponsored by Atlassian.

## Features

- Typed calls for four products, listed under [Coverage](#coverage)
- JQL search by token page, by cursor, or by offset
- Rich text built from typed nodes and validated before it is sent
- API tokens, OAuth 2.0 (3LO), service account tokens, and Data Center personal access tokens
- A raw request for any endpoint without a method
- rustls transport with certificate verification by default and an optional custom trust root
- Plain environment inputs, and FluxEncrypt-compatible encrypted ones behind the `encrypted-env` feature
- Typed `AtlassianError` variants for configuration, transport, API, permission, rate-limit, and validation failures

### Coverage

| Product | Reached with | Covers |
| --- | --- | --- |
| Jira, REST v2 | `client` | Everyday issue work with plain-text descriptions, JQL search, projects, users, fields |
| Jira, REST v3 | `client.v3()` | Issues, comments, worklogs, links, attachments, transitions, projects, versions, components, filters, bulk operations and webhooks, with rich text |
| Jira Software | `client.agile()` | Boards, sprints, epics, backlogs, ranking and estimates |
| Confluence | `client.confluence()` | Spaces, pages, blog posts, comments, attachments, labels, properties, tasks and CQL search |
| Jira Service Management | `client.service_management()` | Service desks, request types, requests, approvals, SLAs, queues, customers and organizations |
| Anything else | `client.request()` | Any endpoint, with the same credentials, host policy, retries and errors |

Assets, organization administration, Bitbucket and Compass have no typed methods. Endpoints that take the same
credentials are reachable through `client.request()`.

The tests run against a local mock, with payloads shaped as Atlassian documents them. They do not call a live site.

## Installation

```bash
cargo add threatflux-atlassian-sdk
cargo add tokio --features macros,rt-multi-thread
```

This resolves the latest published [SDK crate](https://crates.io/crates/threatflux-atlassian-sdk). The current repository
source declares Rust 1.97.1 as its minimum supported Rust version (MSRV).

## Quickstart

Set the Jira Cloud site, account email, and API token:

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

This exact source is compiled in CI as [`examples/quickstart.rs`](examples/quickstart.rs). From the workspace root:

```bash
cargo run -p threatflux-atlassian-sdk --example quickstart
```

By default the client sends `Authorization: Basic base64(email:api_token)` to the routes beneath `JIRA_URL`.
Use an API token, never an Atlassian account password. Atlassian positions Basic auth for personal scripts, bots, and
ad-hoc REST calls; consult [Atlassian's authentication guidance](https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/)
when designing a distributable integration.

## REST v2 Methods

The methods on `AtlassianClient` itself. The other products are documented on [docs.rs](https://docs.rs/threatflux-atlassian-sdk).

| Area | Methods |
| --- | --- |
| Issues | `get_issue`, `create_issue_key`, `create_issue` (creates, then reads the issue back), `update_issue`, `get_project_issues` |
| Search | `search_jql`, `search_jql_raw`, `search_cursor`, `find_issue_by_jql`, `approximate_issue_count`; `search_issues` by offset; `search_users` |
| Comments and history | `add_issue_comment`, `get_issue_comments`, `get_issue_changelog` |
| Assignment and links | `assign_issue`, `create_issue_link`, `delete_issue_link` |
| Attachments | `add_issue_attachment` (one file per call) |
| Workflow | `get_issue_transitions`, `transition_issue`, `transition_issue_by_name` |
| Projects and identity | `get_project`, `search_projects`, `get_projects`, `get_myself` |
| Fields | `get_fields`, `find_custom_field_id`, `update_custom_field`, `update_story_points` |
| Connectivity | `health_check` (calls the current-user endpoint) |

The methods use `/rest/api/2`. Operation availability and returned fields still depend on the Jira tenant, project
configuration, issue type, field schema, and authenticated account permissions. Consult the
[Jira Cloud REST API v2 reference](https://developer.atlassian.com/cloud/jira/platform/rest/v2/intro/) for server-side
behavior.

### Search and project listing

`search_issues`, `get_project_issues` and `get_projects` predate Jira's token-paged search. Atlassian removed
`GET /rest/api/2/search` and deprecated `GET /rest/api/2/project`, so on Jira Cloud these methods walk
`POST /rest/api/2/search/jql` and `GET /rest/api/2/project/search` and return the same types as before. An offset is
served by reading past what it skips, and `total` is Jira's approximate count unless the results reach the last match.
Every query needs a search restriction. A Data Center host, admitted with `HostPolicy::Allowlist`, is still asked through
the older routes.

New work should use `search_jql`, `search_cursor` and `search_projects`, which expose the pages directly, and
`client.v3()` for the v3 issue surface. See Atlassian's
[issue-search reference](https://developer.atlassian.com/cloud/jira/platform/rest/v2/api-group-issue-search/)
and [project endpoint deprecation notice](https://developer.atlassian.com/cloud/jira/platform/deprecation-notice-removal-of-get-filters-and-get-all-projects/).

## Configuration

The simplest path is `AtlassianClient::from_env()`. `AtlassianConfig::new` and `AtlassianConfig::builder` support
explicit configuration.

| Environment variable | Required | Default | Notes |
| --- | --- | --- | --- |
| `JIRA_URL` | Yes | — | Site URL. HTTPS is required unconditionally; `verify_ssl` never gates the scheme. |
| `JIRA_USERNAME` | Yes | — | Account email; plaintext takes precedence over its encrypted form. |
| `JIRA_API_TOKEN` | Yes | — | API token; plaintext takes precedence over its encrypted form. |
| `JIRA_AUTH_SCHEME` | No | `basic` | `bearer` sends `JIRA_API_TOKEN` as a bearer token and needs no `JIRA_USERNAME`. |
| `JIRA_TIMEOUT` | No | `60` | Seconds; an invalid integer is an error. |
| `JIRA_HOST_POLICY` | No | `atlassian-cloud` | `atlassian-cloud` or `allowlist:<host>[,<host>]`. The `loopback` token is refused. |
| `JIRA_VERIFY_SSL` | No | `true` | Read only so that a value meaning *disabled* is a hard error. |
| `JIRA_MAX_RETRIES` | No | `3` | Maximum automatic retries for transient Jira REST read failures. Use `0` to disable. Invalid values are ignored. |

Neither the transport scheme requirement nor certificate verification may be relaxed from the environment; both are
relaxable only by an explicit code call. That is why there is no `JIRA_CERT_PATH` and no way to spell
`JIRA_VERIFY_SSL=false` — see [TLS and Proxy Behavior](#tls-and-proxy-behavior) for the code calls that replace them.

The initial backoff for eligible reads is one second. Change it through the builder or `with_retries`.
The client disables system proxy discovery, so proxy environment variables are
not honored. See the [full configuration reference](https://github.com/ThreatFlux/threatflux-atlassian/blob/main/docs/SDK_CONFIGURATION.md)
for encrypted inputs, precedence, TLS, error, retry, and logging behavior.

`JIRA_URL` must not carry credentials in its authority. A base URL of the form `https://user:token@host` is refused,
because it would put a second credential-bearing value into `AtlassianConfig` — one that the derived `Debug` prints in
full, that the transport logs on every request, and that the host policy cannot see, since the policy is matched against
the URL host and the host excludes the userinfo. Supply the credentials as `JIRA_USERNAME` and `JIRA_API_TOKEN`, where
the token stays inside `SecretString`. A base URL carrying a query string or a fragment is refused for a different
reason: both survive path resolution, so `https://site.atlassian.net/?maxResults=1000` would attach that parameter to
every request the SDK makes.

## Feature Flags

`encrypted-env` is the only flag that gates code and dependencies. The rest preserve package compatibility:
`default-features = false` does not remove the direct client, and `ssl-verification` does not switch TLS
behavior. Certificate verification is controlled at runtime by `AtlassianConfig`.

<!-- BEGIN FEATURES -->
| Feature | Enabled by | Behavior |
| --- | --- | --- |
| `default` | Cargo default | Enables `full`. |
| `full` | `default` | Enables the `direct`, `remote`, and `encrypted-env` features. |
| `direct` | `full` | Compatibility marker; direct code and dependencies are always compiled. |
| `remote` | `full` | Compatibility marker; it gates nothing since the Remote MCP client was removed. |
| `ssl-verification` | Explicit only | Compatibility marker; runtime configuration controls verification. |
| `encrypted-env` | `full` | Compiles the FluxEncrypt decrypt path and the `dotenvy` env-file loader. |
<!-- END FEATURES -->

Turning `encrypted-env` off drops the `fluxencrypt` and `dotenvy` dependencies, and with them `rsa`. The
`*_ENCRYPTED`, `ENV_FILE_ENCRYPTED`, and `ENV_FILE_ENCRYPTED_PATH` variables are then unresolvable: a ciphertext that
would otherwise have to be decrypted is a hard `AtlassianError::Configuration` naming the feature, rather than a silent
downgrade that would remove encryption-at-rest from a deployment that still believed it had it. Plaintext precedence
still applies, so a cleartext `JIRA_API_TOKEN` alongside a `*_ENCRYPTED` value wins as it always does; and a bare
`*_PRIVATE_KEY` with no ciphertext to decrypt is inert in either build.

```bash
cargo add threatflux-atlassian-sdk --no-default-features
```

## Errors, Retries, and Rate Limits

All public operations return `threatflux_atlassian_sdk::Result<T>` with `AtlassianError`:

- `401`, `403`, `404`, and `429` become authentication, permission, not-found, and rate-limit variants;
- other Jira non-success responses become `JiraApi`, carrying status and `Retry-After` but **not** the response body:
  releasing the body requires opting into `DiagnosticsPolicy::JiraErrorFields` or `IncludeBody` via
  `AtlassianClient::with_diagnostics`, and no policy writes the full body to a log;
- reqwest failures become `Http`; JSON decoding and local validation use separate variants;
- `is_retryable()` recognizes `RateLimit`, `Timeout`, and `Http` errors with status 500 or greater. A Jira 5xx response
  mapped to `JiraApi` is not classified as retryable by that helper.

Jira REST reads retry connection failures, request timeouts, and HTTP 429, 502, 503, and 504 before response body decoding.
Backoff is exponential with jitter and honors `Retry-After` up to the 60-second per-delay limit. A longer server delay
returns the response error immediately so callers can reschedule. REST writes keep their
single-attempt behavior. Reconcile the result of an ambiguous write before sending it again.

## TLS and Proxy Behavior

- reqwest is compiled without default features and with its rustls transport.
- Certificate verification is enabled by default, and HTTPS is required.
- `AtlassianConfig::with_cert_path` / `AtlassianConfigBuilder::cert_path` add one custom PEM or DER root certificate; it
  does not replace the built-in roots. This is a **code call only**. An extra trust anchor can sign a certificate the
  system roots would have rejected, so installing one relaxes certificate verification for the chosen destination —
  which the environment is not permitted to do.
- `AtlassianConfigBuilder::verify_ssl(false)` calls `danger_accept_invalid_certs(true)` on an `https://` URL and should
  be limited to controlled local testing. It is certificate verification only: it does not admit an `http://` base URL.
- `HostPolicy::Loopback` is the only way to reach an `http://` destination, only for a literal loopback address, and it
  too is a code call.
- The direct client calls `no_proxy()`, so standard proxy environment variables are intentionally bypassed.

### What the host policy does not cover

`HostPolicy` bounds the **scheme**, not the set of hosts an environment can name. `JIRA_HOST_POLICY` refuses only the
literal `loopback` token; `allowlist:<any-host>` is accepted from the environment. A process whose environment an
attacker can set twice — `JIRA_HOST_POLICY=allowlist:evil.example` together with `JIRA_URL=https://evil.example` — will
send `Authorization: Basic` to `evil.example` over ordinary TLS, and the policy will permit it, because an operator's
own Data Center deployment is indistinguishable from it.

That residual is deliberate and cannot be closed here: a policy that could not be widened from configuration would make
Data Center unusable. What the policy guarantees is that the credential never crosses the wire in cleartext, that the
default admits only Atlassian Cloud tenants, and that widening it requires the environment to be writable in the first
place. Treat `JIRA_HOST_POLICY` as part of the credential: pin it wherever the token is pinned, and keep it out of
workflow-settable inputs.

## Breaking Changes

These need a code or configuration change. The
[changelog](https://github.com/ThreatFlux/threatflux-atlassian/blob/main/CHANGELOG.md) has the details.

- **SDK 0.8.0 removes `AtlassianRemoteClient` and `McpAuthHandler`.** See [Remote MCP](#remote-mcp).
- **SDK 0.8.0 adds public fields.** `AtlassianConfig` gained `auth_scheme` and `OAuthConfig` gained `client_secret`; build
  them with `new` or `builder` instead of a struct literal. `AtlassianError::RateLimit`, `NotFound` and
  `PermissionDenied` gained `diagnostics`, so a pattern that names every member needs `..`.
- **SDK 0.8.0 refuses a redirected write.** It used to become a `GET` that changed nothing and reported success.
- **SDK 0.6.0 moves `AccessToken::expires_at` to `Option<OAuthTimestamp>`.** Parse existing timestamp text
  with `text.parse::<threatflux_atlassian_sdk::OAuthTimestamp>()`. To migrate a Chrono value in
  Rust, pass its `timestamp()` and `timestamp_subsec_nanos()` to `OAuthTimestamp::from_unix_parts`.
  The constructor returns an `Option` and `to_unix_parts()` retrieves the same components.
  Existing token JSON continues to accept offsets, nanoseconds, leap seconds, and signed years
  from -262143 through +262142.
- **`JIRA_CERT_PATH` is no longer read.** It reached `add_root_certificate`, which let an environment install a trust
  anchor for whatever host the same environment chose with `JIRA_URL` — certificate verification relaxed from the
  environment, which is precisely what this crate now guarantees cannot happen. Setting the variable is ignored rather
  than refused, so a deployment that still exports it keeps working against the system roots; the failure mode is a
  refused handshake, never a silently widened one. A Data Center deployment with a private CA passes the same path
  through `AtlassianConfig::with_cert_path`, `AtlassianConfigBuilder::cert_path`, or the CLI's `--cert-path` flag.
- **`JIRA_VERIFY_SSL` no longer disables certificate verification.** A value meaning *disabled* is a hard error rather
  than a silent downgrade. `AtlassianConfigBuilder::verify_ssl(false)` is the code call that survives.
- **A base URL carrying credentials, a query string, or a fragment is refused.** See
  [Configuration](#configuration).

## Rich Text

Under v3, descriptions, comments and worklogs are Atlassian Document Format. Plain text is converted, and a document can
be built from typed nodes: tables, panels, checklists, mentions, statuses, media and more. It is checked against
Atlassian's nesting rules before a request is sent.

```rust
use threatflux_atlassian_sdk::adf::{AdfBlock, AdfDocument, AdfInline, AdfMention, AdfTable, AdfTableRow};

let body = AdfDocument::new([
    AdfBlock::paragraph([
        AdfMention::new("5b10ac8d82e05b22cc7d4ef5").with_text("@Mia").into(),
        AdfInline::text(" two packages are still open"),
    ]),
    AdfTable::new([
        AdfTableRow::header_text(["Package", "Fixed in"]),
        AdfTableRow::text(["openssl", "3.0.16"]),
    ])
    .into(),
]);
```

## OAuth 2.0 (3LO)

`AuthManager` runs the authorization-code flow for an app registered in the Atlassian developer console:

1. `OAuthConfig::new` takes the client ID, client secret, redirect URI and scopes. Add `with_offline_access()` to
   receive a refresh token.
2. `generate_authorization_url` returns the URL where the user grants access.
3. `exchange_code_for_token` trades the code and state from the callback for an `AccessToken`.
4. `accessible_resources` lists the sites the token reaches. Pass a site's `id` to `AtlassianConfig::gateway_url` and
   the token to `AtlassianConfig::bearer`.

The crate starts no callback server and stores no tokens. Atlassian rotates refresh tokens, so save the token that each
`refresh_token` call returns, and restore it with `with_token`. See [`oauth_example.rs`](examples/oauth_example.rs).

## Remote MCP

`AtlassianRemoteClient` was removed. It only spoke to `https://mcp.atlassian.com/v1/sse`, which Atlassian stopped
serving after [June 30, 2026](https://support.atlassian.com/atlassian-rovo-mcp-server/docs/configuring-oauth-2-1/).
Call the REST methods in this crate instead, or point a general MCP client at Atlassian's
[current Rovo MCP server](https://support.atlassian.com/atlassian-rovo-mcp-server/docs/getting-started-with-the-atlassian-remote-mcp-server/). The
`remote` Cargo feature is still accepted, so an existing dependency line keeps resolving.

## Examples

| Example | Purpose | Makes remote changes? |
| --- | --- | --- |
| [`quickstart.rs`](examples/quickstart.rs) | Fetch one Jira issue from environment config | No |
| [`jira_example.rs`](examples/jira_example.rs) | Explore direct reads, including project listing and search, and construct a create request | Reads Jira; does not create the sample issue |
| [`ticket_management.rs`](examples/ticket_management.rs) | Demonstrate ticket/custom-field workflows and JQL search | Performs reads; review before adapting |
| [`products_tour.rs`](examples/products_tour.rs) | Read create-screen fields and active sprints, and send a raw request | No |
| [`oauth_example.rs`](examples/oauth_example.rs) | Sign a user in with OAuth 2.0 and read one issue as them | Creates an OAuth grant for the app |

## Security

`AtlassianConfig`, `AccessToken`, and the OAuth token types implement `Debug` but deliberately not `Serialize`, and
their credential fields are `SecretString`, so `Debug` is redacted and serializing one is a compile error. Jira error
response bodies are **not** included in errors or logs unless you opt into `DiagnosticsPolicy::JiraErrorFields` or
`IncludeBody` via `AtlassianClient::with_diagnostics`. Then Jira's error messages are part of the returned error, and
`health_check` and `create_issue` can log them. Prefer least-privilege service accounts, rotate API tokens, keep certificate verification on,
and avoid committing plaintext or encrypted secrets alongside their private keys. Report vulnerabilities through the
repository's [security policy](https://github.com/ThreatFlux/threatflux-atlassian/security/policy).

## License

Licensed under the [MIT License](https://github.com/ThreatFlux/threatflux-atlassian/blob/main/LICENSE).
