# Usage Guide

This guide covers the SDK for Jira, Confluence and Service Management, the operator CLI, and the config-driven GitHub Action. The project is not
affiliated with, endorsed by, or sponsored by Atlassian.

## Install the SDK

Install the latest published [SDK crate](https://crates.io/crates/threatflux-atlassian-sdk):

```bash
cargo add threatflux-atlassian-sdk
cargo add tokio --features macros,rt-multi-thread
cargo add serde_json # for the examples that read or build JSON
```

For unreleased source, pin a reviewed full commit rather than a moving branch or assuming a GitHub release tag equals
the Cargo package version:

```toml
[dependencies]
threatflux-atlassian-sdk = { git = "https://github.com/ThreatFlux/threatflux-atlassian.git", rev = "<full-commit-sha>" }
```

Current source declares Rust 1.97.1 as its MSRV. Crates.io packages and
[GitHub source or binary releases](https://github.com/ThreatFlux/threatflux-atlassian/releases) are separate channels.
A release tag can differ from the Cargo package versions embedded in its source, so inspect the tagged manifest when
exact package provenance matters.

## Direct Jira REST Usage

<!-- BEGIN ENV_VARS -->
Required environment variables:

- `JIRA_URL` (HTTPS only; the requirement does not depend on any other variable)
- `JIRA_USERNAME`
- `JIRA_API_TOKEN`

Optional environment variables:

- `JIRA_AUTH_SCHEME` (`basic` by default; `bearer` sends `JIRA_API_TOKEN` as a bearer token and needs no username)
- `JIRA_TIMEOUT` (60 seconds by default)
- `JIRA_HOST_POLICY` (`atlassian-cloud` by default; `allowlist:<host>[,<host>]` for Data Center; `loopback` is refused)
- `JIRA_VERIFY_SSL` (`true`; only values meaning *enabled* are accepted, and one meaning *disabled* is a hard error)
- `JIRA_MAX_RETRIES` (defaults to `3` automatic retries for transient Jira REST read failures; use `0` to disable)
<!-- END ENV_VARS -->

`JIRA_VERIFY_SSL` covers certificate verification only and never the scheme. HTTPS is required whatever it is set to;
the one `http://` destination the SDK admits is a literal loopback address under `HostPolicy::Loopback`, which is a code
call (`AtlassianConfigBuilder::host_policy`) that no environment variable can reach. Certificate verification itself is
relaxed only by `AtlassianConfigBuilder::verify_ssl(false)`, and only for an `https://` URL.

There is no `JIRA_CERT_PATH`: a custom trust root can vouch for whatever host the same environment named in `JIRA_URL`,
so it is settable only in code (`AtlassianConfig::with_cert_path`) or, for the CLI, with `--cert-path`.

`JIRA_HOST_POLICY` decides where the credential may be sent, and an environment that can set it can widen the allowlist
to an arbitrary `https` host. The default is a safe default rather than a containment boundary against a hostile
environment; pin it wherever the API token is pinned.

The client uses Basic auth with the account email and API token unless told otherwise, and disables system proxy
discovery. See the [configuration reference](SDK_CONFIGURATION.md) for exact precedence, encrypted inputs,
TLS, retry, and logging behavior.

Example:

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

### Products

One client reaches every product the account can use:

```rust
use threatflux_atlassian_sdk::agile::{BoardQuery, SprintQuery};
use threatflux_atlassian_sdk::{ApiRequest, AtlassianClient};

async fn active_sprints(client: &AtlassianClient) -> threatflux_atlassian_sdk::Result<()> {
    let boards = BoardQuery::new().with_board_type("scrum");
    for board in client.agile().list_boards(&boards).await?.values {
        let active = SprintQuery::new().with_state(["active"]);
        for sprint in client.agile().list_sprints(board.id, &active).await?.values {
            println!("{:?} runs {:?}", board.name, sprint.name);
        }
    }

    // Anything without a method.
    let request = ApiRequest::get(["rest", "api", "3", "configuration"]);
    let settings: serde_json::Value = client.request(&request).await?.json()?;
    println!("Voting enabled: {}", settings["votingEnabled"]);
    Ok(())
}
```

The compiled [`products_tour.rs`](../crates/threatflux-atlassian-sdk/examples/products_tour.rs) also reads which fields a
new issue needs.

Lists come one page at a time. A page says where the next one starts, through `next_start_at()`, a token or a cursor.
See the [coverage table](../crates/threatflux-atlassian-sdk/README.md#coverage) for what each product offers.

### Search and project listing

Enhanced search lives in `threatflux_atlassian_sdk::search`: `SearchRequest` and `SearchPage` for
`POST /rest/api/3/search/jql`, the token-paginated `SearchCursor` for walking it, and
`ProjectSearchQuery`/`ProjectSearchPage` for `GET /rest/api/3/project/search`. Send them with `client.search_jql`,
`client.find_issue_by_jql`, `client.search_cursor` and `client.search_projects`; ADF-shaped reads and writes hang off
`client.v3()`.

`search_issues`, `get_project_issues` and `get_projects` keep their older, offset-shaped signatures. Atlassian removed
`GET /rest/api/2/search` and deprecated `GET /rest/api/2/project`, so on Jira Cloud these helpers walk
`POST /rest/api/2/search/jql` and `GET /rest/api/2/project/search` and assemble the old answer:

- an offset is served by reading past the results it skips;
- `total` is exact when the results reach the last match, and Jira's approximate count otherwise;
- a query without a search restriction, such as `ORDER BY created DESC`, is refused before it is sent.

A Data Center host admitted with `HostPolicy::Allowlist` is still asked through the older routes. See the official
[issue-search reference](https://developer.atlassian.com/cloud/jira/platform/rest/v2/api-group-issue-search/) and
[project deprecation notice](https://developer.atlassian.com/cloud/jira/platform/deprecation-notice-removal-of-get-filters-and-get-all-projects/).

## Remote MCP

`AtlassianRemoteClient` was removed. It only spoke to `https://mcp.atlassian.com/v1/sse`, which Atlassian stopped
serving after [June 30, 2026](https://support.atlassian.com/atlassian-rovo-mcp-server/docs/configuring-oauth-2-1/).
Use the REST methods described above, or a general MCP client with Atlassian's
[current Rovo MCP server](https://support.atlassian.com/atlassian-rovo-mcp-server/docs/getting-started-with-the-atlassian-remote-mcp-server/).

## CLI Usage

Build locally:

```bash
cargo build -p threatflux-atlassian-cli --release
./target/release/tflux-atlassian --help
```

Install the latest published [CLI crate](https://crates.io/crates/threatflux-atlassian-cli):

```bash
cargo install --locked threatflux-atlassian-cli
```

[GitHub Releases](https://github.com/ThreatFlux/threatflux-atlassian/releases) also provides platform binaries. Verify
the adjacent SHA-256 file when using a release asset. For an unreleased source install, use `--git` with a reviewed
`--rev <full-commit-sha>`.

Typical commands:

```bash
tflux-atlassian profile
tflux-atlassian issue-get KAN-123
tflux-atlassian issue-search --jql "project = KAN ORDER BY created DESC" --limit 10
tflux-atlassian issue-comment-add KAN-123 --body-file ./review.md
tflux-atlassian issue-comments KAN-123 --limit 25
tflux-atlassian users-search --query "Example User"
tflux-atlassian issue-assign KAN-123 --account-id ACCOUNT_ID
tflux-atlassian issue-update KAN-123 ./update.json
tflux-atlassian issue-link-create --link-type Blocks --inward KAN-123 --outward KAN-456
tflux-atlassian issue-attachment-add KAN-123 ./evidence.txt
tflux-atlassian issue-changelog KAN-123 --limit 25
tflux-atlassian issue-transition KAN-123 --status "In Progress"
```

`issue-search`, `project-issues` and `projects-list` run on Jira's current endpoints. `--start` skips results by reading
past them, and `total` is approximate unless the output reaches the last match.

The standalone comment command does not transition the issue. Use `issue-update`
with a JSON body containing a `fields` object for general edits such as summary,
description, priority, labels, parent, or assignee. Use `issue-link-delete LINK_ID`
and `issue-assign KEY --unassign` for their corresponding removal operations.

## Local Development

The repo keeps the standard ThreatFlux Rust template tooling:

```bash
make dev-setup
make docs-check
make fmt
make lint
make test
make sbom
make ci
```

## Releases and Container Image

- Release artifacts are built around the CLI binary `tflux-atlassian`.
- GitHub release tags identify artifact/source releases and can differ from the Cargo package versions embedded in the
  tagged source.
- GitHub releases attach CycloneDX SBOMs for the SDK and CLI crates.
- The container image embeds a CycloneDX SBOM at `/usr/share/doc/threatflux-atlassian/sbom.cdx.json`. The Docker
  workflow also keeps an SPDX SBOM of each pushed image as the `sbom.spdx.json` workflow artifact; it is not attached
  to the GitHub Release, so that job never needs write access to repository contents.
- The container image holds static binaries, CA certificates and build records, and runs as uid 65532 with no shell or
  package manager. See [Container images](ARCHITECTURE.md#container-images). Its entrypoint is `tini`, so pass the CLI as
  the command, for example
  `docker run --rm ghcr.io/threatflux/threatflux-atlassian tflux-atlassian --help` (`app` is the same binary).
- Release publishing verifies both crates with one multi-package `cargo publish --dry-run`, publishes the SDK, waits
  for crates.io index propagation, then publishes the CLI. A version that already exists on crates.io is skipped, and
  a real release whose manifest version differs from the release version fails instead of publishing.
- Publishing uses [crates.io trusted publishing](https://crates.io/docs/trusted-publishing): the `release.yml` publish
  job runs in the `crates-io` environment and exchanges its GitHub OIDC identity for a short-lived token through
  `rust-lang/crates-io-auth-action`. No crates.io API token is stored in GitHub, and dry runs never request one.
  The `crates-io` environment only deploys from `v*` tags, so a real publish runs from the release tag push (or a
  dispatch on that tag, `gh workflow run release.yml --ref vX.Y.Z -f version=X.Y.Z`); a real run dispatched on a
  branch stops at the publish job.
- Auto Release cuts releases with the `threatflux-automation` GitHub App. `main` is protected, so the App pushes the
  version bump to `automation/release/auto` and opens a `chore(release): vX.Y.Z` pull request whose CI runs like any other.
  The pull request moves the `Unreleased` entries of `CHANGELOG.md` into a dated `## [X.Y.Z]` section, and a comment on
  it shows the CLI's version output before and after the bump.
  Explicit manual `patch`, `minor`, or `major` requests use separate
  `automation/release/manual-<bump>` branches so an automatic patch proposal cannot
  replace an open manual major/minor release proposal.
  Once it is merged, the next Auto Release run tags the merged commit as the App, and that tag push starts
  `release.yml` and `docker.yml`. The GitHub Release takes its notes from that `CHANGELOG.md` section.

## GitHub Action Usage

The shared action is intended for thin per-repo workflows and a committed config file.

Its deduplication step runs on enhanced search: it builds a `SearchRequest` and walks `client.search_cursor` against
`POST /rest/api/3/search/jql`, so it no longer touches the legacy `/rest/api/2/search` route or inherits that
endpoint's removal risk. Issue creation goes through `client.v3()` against the supported direct issue endpoint.

If a create response leaves the outcome unknown, the Action searches for the exact label written by that request.
It reports a single matching issue as deduplicated. If the lookup fails, finds multiple matches, or the issue is
not yet visible in Jira's index, the Action fails and preserves the original error for investigation before retry.

### Required GitHub variables and secrets

- `vars.JIRA_BASE_URL`
- `vars.JIRA_EMAIL`
- `secrets.JIRA_API_TOKEN`
- optional: `vars.JIRA_PROJECT_KEY`
- optional: `vars.JIRA_ASSIGNEE_ACCOUNT_ID`

The action accepts `JIRA_BASE_URL` and `JIRA_EMAIL` directly, then maps them onto the SDK's `JIRA_URL` and
`JIRA_USERNAME` expectations internally.

### Consumer workflow example

```yaml
name: Create Jira issue for HIGH Dependabot issues

on:
  issues:
    types: [opened]

permissions:
  contents: read

jobs:
  create-jira-issue:
    if: |
      github.event.issue.user.login == 'dependabot[bot]' ||
      github.event.issue.user.login == 'dependabot-preview[bot]'
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: ThreatFlux/threatflux-atlassian@<full-commit-sha> # Pin a reviewed commit in production
        with:
          config-path: .github/threatflux/jira-automation.yml
        env:
          JIRA_BASE_URL: ${{ vars.JIRA_BASE_URL }}
          JIRA_EMAIL: ${{ vars.JIRA_EMAIL }}
          JIRA_API_TOKEN: ${{ secrets.JIRA_API_TOKEN }}
          JIRA_PROJECT_KEY: ${{ vars.JIRA_PROJECT_KEY }}
          JIRA_ASSIGNEE_ACCOUNT_ID: ${{ vars.JIRA_ASSIGNEE_ACCOUNT_ID }}
```

### Repo config example

Configure rules so each event matches at most one rule. If two rules match the same event, the Action names both
rules and fails before contacting Jira or writing step outputs. Narrow their event, action, actor, or severity patterns.

Commit a config file such as `.github/threatflux/jira-automation.yml`:

```yaml
version: 1
rules:
  - id: dependabot-high-issues
    when:
      event: issues
      action: opened
      actor_in:
        - dependabot[bot]
        - dependabot-preview[bot]
    extract:
      severity:
        from: issue.body
        regex: '(?mi)^severity:\s*(high|critical)\b'
    jira:
      project_key: ${JIRA_PROJECT_KEY:-KAN}
      issue_type: Bug
      assignee_account_id: ${JIRA_ASSIGNEE_ACCOUNT_ID:-}
      priority_by_severity:
        high: High
        critical: Highest
      summary: "[Dependabot][{{ severity_title }}] {{ issue.title }}"
      description_format: text
      description: |
        {{ severity_title }}-severity Dependabot security alert.

        Repository: {{ repository.full_name }}
        GitHub Issue: {{ issue.html_url }}

        ---
        {{ issue.body }}
      labels:
        - dependabot
        - security
      dedupe:
        strategy: sha256
        label_prefix: dependabot-alert
        fields:
          - repository.full_name
          - issue.title
```

Interpolation follows shell-style semantics:

- use `${VAR}` for required values
- use `${VAR:-default}` for optional values or defaults
- `${VAR:-default}` also falls back when GitHub passes an empty string for an unset `vars.*` value

Only an allowlisted name is expanded. `JIRA_PROJECT_KEY`, `JIRA_ASSIGNEE_ACCOUNT_ID` and
`JIRA_DESCRIPTION` are allowed by default; any other name fails the config load, whether or not the
variable is set. A workflow opts additional names in by setting
`THREATFLUX_CONFIG_ENV_ALLOWLIST` to a comma-separated list in the step environment, for example
`THREATFLUX_CONFIG_ENV_ALLOWLIST: TEAM_LABEL,SERVICE_TIER`. The opt-in lives in the workflow, not in
the config file, so a config proposed by a pull request cannot widen it. Credential-shaped names such
as `JIRA_API_TOKEN` or `GITHUB_TOKEN` stay refused even when they are opted in.

### Reconciliation, migration, and dedupe identity

Per-rule keys decide what happens when a delivery belongs to a Jira issue that already exists, and how
issues labelled by an earlier scheme are still found. They are per rule rather than action inputs because
the rules in one config can route to different projects, and those do not have to agree on a policy.

By default a rule only creates. A delivery whose issue exists is reported as `deduped` and changes nothing.

#### Updating the issue that exists

`on_existing` says what the rule does with that issue:

| Value | Effect |
|---|---|
| `noop` | Nothing. This is the default. |
| `update` | Sets the summary, the description and the priority to what the rule renders from the event, and adds the labels in `jira.labels` that are missing. |
| `comment` | Adds a comment that says what happened on GitHub, with the title, the severity and a link. |
| `update_and_comment` | Both. |

`update` leaves the assignee, the status, the issue type and any other label as people set them. It does overwrite
edits made in Jira to the summary, the description and the priority, and a description that renders to nothing
clears the field.

A rule matches one action of the `issues` event, so give the later events a rule of their own. This config creates the
issue when it is opened and keeps it current when it is edited:

```yaml
version: 1
rules:
  - id: alert-opened
    when:
      event: issues
      action: opened
    extract: &extract
      severity:
        from: issue.body
        regex: '(?mi)^severity:\s*(high|critical)\b'
    jira: &jira
      project_key: KAN
      issue_type: Bug
      priority_by_severity:
        high: High
        critical: Highest
      summary: "[{{ severity_title }}] {{ issue.title }}"
      description: "{{ issue.body }}"
      dedupe:
        strategy: sha256
        fields:
          - repository.full_name
          - issue.title
  - id: alert-edited
    when:
      event: issues
      action: edited
    extract: *extract
    jira: *jira
    on_existing: update
```

List both types in the workflow, and let one delivery for an issue finish before the next starts:

```yaml
on:
  issues:
    types: [opened, edited]

concurrency:
  group: jira-${{ github.event.issue.number }}
  cancel-in-progress: false
```

GitHub keeps only the newest waiting run of a group. When several edits arrive at once, the ones in between can be
dropped; the newest carries the issue as it stands, so `update` ends up right and `comment` can miss one.

`update.when_resolved` decides about an issue whose status is in Jira's *Done* category. It still carries its label,
so it still matches. `skip`, the default, writes nothing to it and reports the delivery as `deduped`. `reconcile`
applies the rule to it anyway. Neither reopens it, and neither creates a second issue. If another issue with the same
label is still open, the delivery goes to that one instead. Setting `reconcile` on a rule that writes nothing to
existing issues fails the config load.

Before it writes, the Action reads every issue the search found, because Jira's search can lag behind, and picks the
best match from what they hold now. If the one the search put first no longer matches, or only by something weaker
than before, such as its summary instead of a label, nothing is changed and the step fails.

A failed step can be run again. GitHub then sends the original event, which can be older than what Jira shows, so a
rule that updates stores the time of the event in the issue property `threatflux.source-event`, in the same request as
the fields, when it creates an issue and when it updates one. An event of the same GitHub issue with an earlier time
then rewrites no fields. An event of another GitHub issue that shares the Jira issue, which `identity: fields` allows,
still does. GitHub gives whole seconds, so of two edits within one second, running the first again can restore its
older fields. Each comment ends with a `tflux-delivery-` marker, and a run that finds its marker adds no second
comment. Both checks cover every issue that matched the rule in the search, even if its labels have changed since. An
issue that only shares words with the summary is not looked at. The account needs the *Browse projects* and *Edit
issues* permissions, *Add comments* to comment, and *Link issues* to link duplicates.

Two deliveries can still each create an issue: at the same moment without a `concurrency` group, or within the few
seconds before Jira's search shows a new issue. When a rule that may write to existing issues later sees more than one
issue with its label, the one with the lowest Jira ID keeps it. On the others the label gets the ending `-duplicate`,
and they get a *Duplicate* link to the first. A label that would get longer than Jira's 255 characters loses its first
ones. Resolved issues are included only under `reconcile`. If the issue with the lowest ID is resolved and a copy is
still open, both keep the label, under `reconcile` too. A copy also keeps it while it shows an event that the first
issue has not caught up with. None is closed or deleted. If Jira refuses that, for example on a site without a
*Duplicate* link type, the step logs a warning and still succeeds.

#### Dedupe identity

```yaml
# An excerpt of one rule; `when`, `extract` and the rest of `jira` are as in the example above.
rules:
  - id: dependabot-high-issues
    jira:
      dedupe:
        strategy: sha256
        identity: repo_issue
        label_prefix: dependabot-alert
        fields:
          - repository.full_name
          - issue.title
```

`jira.dedupe.identity` is the one default that is not the old behaviour, because the identity scheme itself
changed. `repo_issue` labels an issue `{label_prefix}-gh-{repository_id}-{issue_number}`: one Jira issue per
GitHub issue, stable when the GitHub issue is retitled. `fields` keeps the `0.4.x` content grouping, a
digest over `dedupe.fields`. The difference runs both ways, and the second direction is the one to plan for:
retitling a GitHub issue no longer mints a second Jira issue, but two different GitHub issues that share a
title in one repository no longer collapse onto one Jira issue either. For a feed that reuses titles across
dependency bumps that is a permanent increase in ticket volume. `identity: fields` is the opt-out for a
consumer who wants title-level grouping on purpose, and it is live: it decides both the label a rule writes
and the label it looks up, so the two can never disagree.

`dedupe.fields` stays required under either identity: it defines the SHA-256/12 rung the lookup registers
on its own, in the same query as the canonical label, which is how issues an earlier release created keep
being found instead of being duplicated on the first delivery after an upgrade. Under `identity: fields`
that rung and the canonical label are the same string, so the query carries it once.

#### Moving issues off an older label

`migration.adopt: true` moves an issue that was found through an older label onto the current one: it adds the
canonical label and removes the older ones in one edit. Without it every future delivery keeps finding the issue the old
way. Adoption changes nothing else, and works with any `on_existing`. Turn it on before `update` if several GitHub issues
with the same title share one Jira issue, which the older labels allowed: the first delivery takes that Jira issue over,
and each other GitHub issue gets its own. Without adoption they would overwrite each other. Releases up to `0.4.x` and
other tools that search for the older label stop finding an adopted issue.

`migration.summary_fallback: true` also looks for an issue by its summary, for issues created before any dedupe label
existed. `summary ~ "..."` is a text match that returns issues sharing words with this one, so a match counts only if the
summary is byte-for-byte the one this rule renders and the issue carries no dedupe label of another GitHub issue. That
covers the current label under any prefix, and the older formats this rule knows. Use it with `adopt`, because a changed
title ends the match.

`migration.legacy_labels` declares label formats to recognise, in precedence order, in addition to the
two the lookup registers on its own — the canonical label and the SHA-256/12 label this Action wrote
through `0.4.x`. Those two need no configuration and are queried today. Every parameter of the hashed
preimage is a key because none of them can be inferred from a label string, and a wrong guess in a release
costs a release cycle where a wrong guess here costs an edit. Declare a format only against real label
strings and the events that produced them; a format that is close but not exact matches nothing, and
nothing is what a missed match looks like.

The `dedupe-label` subcommand includes each rule's configured formats and any `--legacy` candidates.
It prints the labels and JQL without contacting Jira. Compare the output against an existing Jira label before
adding a candidate to production configuration. See the Action's README for the invocation.

For example, add a verified SHA-256/16 format to a rule:

```yaml
# Include the rule's existing when, extract, and jira settings.
rules:
  - id: dependabot-high-issues
    migration:
      legacy_labels:
        - id: acme-sha256-16
          digest: sha256
          hex_chars: 16
          fields:
            - repository.full_name
            - issue.title
          label_prefix: jira-automation
          separator: "-"
          joiner: "\n"
          preimage_prefix: excluded
```

| Legacy entry key | Meaning | Default |
|---|---|---|
| `id` | Name this format is reported under. Use a unique ID within the rule and its CLI candidates. | required |
| `digest` | Hash the preimage is run through | required |
| `hex_chars` | Leading hex characters of the digest the label keeps | required |
| `fields` | Event field paths, in the order the preimage joins them | required |
| `label_prefix` | Prefix the label starts with | `jira.dedupe.label_prefix` |
| `separator` | Text between the prefix and the truncated digest | `-` |
| `joiner` | Text the preimage values are joined with | a newline |
| `preimage_prefix` | Whether, and where, the prefix joins the preimage | `excluded` |

`v0-sha256-12` is reserved for the built-in SHA-256/12 format.

#### The values each key admits

Every key that takes a fixed set of values takes exactly these. A value outside the set fails the config
load naming the set.

<!-- BEGIN ACTION_CONFIG_VALUES -->
| Key | Accepted values | Default |
|---|---|---|
| `on_existing` | `noop`, `update`, `comment`, `update_and_comment` | `noop` |
| `update.when_resolved` | `skip`, `reconcile` | `skip` |
| `jira.dedupe.identity` | `repo_issue`, `fields` | `repo_issue` |
| `migration.legacy_labels[].digest` | `sha1`, `sha256` | required |
| `migration.legacy_labels[].preimage_prefix` | `excluded`, `first`, `last` | `excluded` |
<!-- END ACTION_CONFIG_VALUES -->

`scripts/check_docs.py` compares this table with `crates/threatflux-atlassian-action/src/config.rs`.

### Action inputs and outputs

Inputs:

- `config-path`
- `dry-run`
- `log-level`
- optional `event-name`
- optional `event-path`

Outputs:

- `matched-rule-id`
- `created`
- `jira-issue-key`
- `deduped`
- `updated`: `true` when the step changed a Jira issue that already existed
- `severity`

The `event-name` and `event-path` overrides exist mainly for fixture-based tests and local debugging. Normal GitHub
usage should rely on the runner-provided event context.
