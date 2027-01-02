# Changelog

All notable changes to the ThreatFlux Atlassian workspace (`threatflux-atlassian-sdk`, `threatflux-atlassian-cli` and
the Jira GitHub Action) are documented in this file. Versions without a section here are described by their GitHub Releases.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). The release workflow uses the section for a version as
the notes of its GitHub Release.

## [0.9.0] - 2027-01-02

### Added

- GitHub Action: a rule can change the Jira issue that already exists for a delivery. `on_existing` set to `update`,
  `comment` or `update_and_comment` rewrites its summary, description and priority, comments on it, or does both.
  `update.when_resolved: reconcile` includes issues that are already done. Until now the Action refused these settings.
- GitHub Action: `migration.adopt` moves an issue from an older dedupe label to the current one, and
  `migration.summary_fallback` finds issues that never had a label. Both were refused as well.
- GitHub Action: a rule that may write to existing issues settles duplicates it finds. The lowest Jira ID keeps the
  dedupe label, and the others are labelled and linked as its duplicates. If that one is resolved and a copy is still
  open, both keep the label.
- GitHub Action: an `updated` output, `true` when the step changed a Jira issue that already existed.
- SDK: `with_property` on `V3CreateIssueRequest` and `V3UpdateIssueRequest` sets issue properties in the same request as
  the fields.
- SDK: `V3CommentPage::comments_returned` tells a page without comments from an answer that left the list out.

## [0.8.1] - 2026-12-31

### Security

- `health_check`, `create_issue` when it cannot read the new issue back, and `search_issues` when the count fails log
  only the HTTP status of the failure. With `DiagnosticsPolicy::JiraErrorFields` or `IncludeBody` they also logged
  Jira's error messages, which are meant for the returned error alone.

## [0.8.0] - 2026-12-30

### Changed

- ADF tables, panels, expands, task and decision lists, media, mentions, emoji, dates, statuses, link cards, colours and
  sub/superscript parse into their own `AdfBlock`, `AdfInline` and `AdfMark` variants instead of `Unknown`.
- `AdfDocument::validate` follows Atlassian's schema for what a node may hold. It now also refuses a heading, rule or
  quotation in a list item, a heading or rule in a quotation, an empty quotation, and `code` combined with any mark but
  `link`.
- A redirected write is an error instead of a success. A 302 used to turn it into a `GET` that changed nothing. Reads
  still follow redirects, but never from HTTPS to HTTP, not with a body or a header the caller added, and without
  naming the first address in a `Referer`.
- **Breaking:** `AtlassianError::RateLimit`, `NotFound` and `PermissionDenied` gained a `diagnostics` member, as
  `Http`, `Authentication` and `JiraApi` already have. A pattern that names every member needs `..`, and code that
  builds one of these variants sets `diagnostics: None`.
- **Breaking:** `AtlassianConfig` gained the public field `auth_scheme`. Code that builds the struct member by member
  sets `auth_scheme: AuthScheme::Basic`; `new` and `builder` are unaffected.
- **Breaking:** `OAuthConfig` gained the public field `client_secret`. Build one with `OAuthConfig::new`, which takes it.
- `AuthManager` follows Atlassian's documented OAuth 2.0 (3LO) flow: the token and refresh requests are JSON and carry
  the client secret, and the authorization URL asks for `prompt=consent`.
- Overlapping `AuthManager::refresh_token` calls share one renewal. Each used to spend the same single-use refresh token.
  A refresh that a sign-out or a new sign-in overtakes is an error, and its token is discarded. A sign-out also ends a
  sign-in that is waiting for its callback, and a callback completes only the newest sign-in, once.
- A request to Atlassian's sign-in service gives up after a minute, or after `AuthManager::with_timeout`. It had no limit.
- `AtlassianError::status_code` answers for every error that came from a response, not only for `Http`. It is no longer
  a `const fn`.

### Removed

- **Breaking:** `AtlassianRemoteClient` and `McpAuthHandler`. They only spoke to `https://mcp.atlassian.com/v1/sse`, which
  Atlassian stopped serving after June 30, 2026, so nothing they did could still work. Use the REST methods, or a
  general MCP client with Atlassian's current server. The `remote` Cargo feature is still accepted and gates nothing.

### Deprecated

- `AuthManager::create_atlassian_oauth_config`, which cannot carry a client secret. Use `OAuthConfig::new`.

### Added

- Confluence Cloud through `AtlassianClient::confluence`: pages, blog posts, whiteboards, databases, folders, embeds and
  custom content, with their comments, attachments, labels, versions, properties, likes, permissions and
  classification; spaces and space roles; tasks, users, watches, copying, archiving and CQL search. It uses REST v2, and
  v1 only where v2 has nothing equal.
- Jira Service Management through `AtlassianClient::service_management`: customer requests with their comments,
  attachments, participants, approvals, SLAs, transitions and feedback; service desks, queues, request types, customers,
  organizations and knowledge base articles.
- `UploadFile`, a file to send to either of them, from memory or from a path.
- A list that hands out the cursor it was just asked with, or serves an earlier page than the one asked for, is an error
  in the typed clients, `search_projects` and `get_comments`. A loop over it would never end.
- The error for a write that Atlassian accepted and whose reply could not be read says so, and carries the status. That
  includes `create_issue`, `create_issue_key`, `add_issue_comment`, `add_issue_attachment` and `v3().add_comment`.
- Typed, validated ADF writes for the nodes and marks named under *Changed*, in descriptions, comments and worklogs.
- Much more of Jira's v3 API on `AtlassianClient::v3`:
  - issues: delete, create and edit screens, bulk create, bulk read, history, archiving, transitions, assignment and
    notification mail;
  - collaboration: comment edits, watchers, votes, worklogs, issue links and link types, remote links and attachments;
  - setup: projects, versions, components, fields, issue types, statuses, priorities, labels, users, permissions and
    saved filters;
  - bulk operations with their progress, and webhooks.
- `V3AddCommentRequest::with_visibility` limits a comment to a group or role.
- Jira Software through `AtlassianClient::agile`: boards and their configuration, sprints, epics, backlogs, ranking and
  estimates. Lists of issues use the `/rest/software/1.0` routes, because Atlassian turns off the `/rest/agile/1.0` ones
  on 30 January 2027.
- `V3Issue::other` keeps what `expand` adds to an issue, such as `changelog` and `renderedFields`.
- `AuthManager::accessible_resources` lists the sites an OAuth token reaches, `AuthManager::with_token` restores a saved
  token, and `OAuthConfig::with_offline_access` asks for a refresh token.
- `AtlassianClient::request` sends an `ApiRequest` to any endpoint, with the client's credentials, host policy, read
  retries and error mapping. See the `raw` module.
- Bearer authentication for REST, through `AuthScheme`, `AtlassianConfig::bearer`, the builder's `bearer_token`,
  `AtlassianClient::with_bearer_token` and `JIRA_AUTH_SCHEME`. It covers OAuth access tokens, service account tokens and
  Data Center personal access tokens.
- `AtlassianConfig::gateway_url` builds the `api.atlassian.com` base URL that OAuth and scoped API tokens need.
- Rate-limit detail on errors. `AtlassianError::retry_after` gives the wait the server asked for, and
  `ResponseDiagnostics` records `RateLimit-Reason`, `X-RateLimit-Limit`, `X-RateLimit-Remaining` and
  `X-RateLimit-Reset`.
- `AtlassianClient::search_projects` sends `ProjectSearchQuery` to paged project search, and
  `ProjectSearchPage::next_start_at` gives the next offset.

### Fixed

- The OAuth token reply Atlassian documents has no `token_type` and failed to parse. It defaults to `Bearer`.
- `AuthManager::exchange_code_for_token` refuses a callback when it has no stored state to compare it with. It used to
  skip the check.
- `search_issues`, `get_project_issues`, `get_projects` and the CLI's `issue-search`, `project-issues` and
  `projects-list` work on Jira Cloud again. They called `GET /rest/api/2/search`, which Atlassian removed, and the
  deprecated `GET /rest/api/2/project`; they now walk `POST /rest/api/2/search/jql` and
  `GET /rest/api/2/project/search`. Signatures, flags and output stay the same. `total` is approximate unless the
  results reach the last match. A Data Center host is still asked through the older routes.
- A query that only orders its results is refused before it is sent, as `SearchRequestError::UnboundedJql`. Jira answers
  one with a 400.
- `get_issue`, `create_issue` and `search_issues` read an issue that has a parent. Jira nests the parent as a summary
  with no project, labels or components, which failed the whole reply. `create_issue` could therefore report an error
  for a child issue it had just created.
- `create_issue` returns `AtlassianError::IssueCreatedUnread`, with the new issue's key, when the create worked and
  reading the issue back did not. It is never retryable. `tflux-atlassian issue-create` prints the key and exits 0 in
  that case, so a script that retries on failure no longer creates a duplicate.
- `IssueStatus::category` is filled from `statusCategory`, the name Jira uses. It was always empty before.

## [0.6.0] - 2026-11-22

### Changed

- Removed Chrono from the workspace dependency graph. In SDK 0.6.0,
  `AccessToken::expires_at` uses `Option<OAuthTimestamp>`. Parse the same timestamp strings
  with `text.parse::<OAuthTimestamp>()` or convert an existing UTC value with
  `OAuthTimestamp::from_unix_parts(old.timestamp(), old.timestamp_subsec_nanos())`.
  Existing token JSON retains its offset handling, extended year range, nanosecond precision and
  leap seconds. OAuth lifetimes outside the supported range return an authentication error.

### Fixed

- `release.yml` writes the Windows archive's `.sha256` file with an LF line ending, like the Unix archives' files.
  Every `tflux-atlassian-windows-amd64.zip.sha256` asset published so far (0.5.0 to 0.5.2) ends in CRLF, so
  `shasum -a 256 -c` and macOS `sha256sum -c` report the archive as missing; check one with
  `tr -d '\r' < tflux-atlassian-windows-amd64.zip.sha256 | shasum -a 256 -c` (the hash itself is correct).

## [0.5.2] - 2026-10-07

A maintenance release covering the toolchain, dependencies, container images and release automation. The SDK, CLI
and Action behavior is unchanged from 0.5.1.

### Changed

- The toolchain and the Docker builders use stable Rust 1.99.0. The MSRV rises from 1.96.0 to 1.97.1, which the
  latest stable FluxEncrypt (0.7.5) requires. Stable dependencies and the immutable GitHub Actions pins are refreshed.
- Both images, `Dockerfile` (the CLI) and `action.Dockerfile` (the Jira Action), build on `rust:1.99.0-trixie` and run
  on distroless `gcr.io/distroless/cc-debian13:nonroot`, both pinned by digest. The runtime has no shell or package
  manager and runs as uid/gid 65532 instead of the `app` user (uid 1000). The CLI image keeps `tini` as its
  entrypoint and `app` as its command; `tflux-atlassian` is a new link to the same binary.

### Security

- Both crates publish through crates.io trusted publishing: the release job exchanges its GitHub OIDC identity for a
  short-lived token, and no crates.io API token is stored in GitHub. A release whose manifest version differs from
  the release version fails instead of publishing.
- Release builds resolve their source to one commit in `main` history and reject unmerged, fork and pull request
  sources. Release images never read or write the shared build cache.
- Auto Release runs as the `threatflux-automation` GitHub App. Its release pull request runs CI like any other, and
  its tag push starts the release and container workflows.
- `release.yml` and `auto-release.yml` accept `dry_run` on a manual dispatch to rehearse a release without tagging,
  releasing, publishing or pushing anything.
