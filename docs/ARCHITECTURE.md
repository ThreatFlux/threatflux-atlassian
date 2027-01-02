# Architecture

## Crates

| Crate | Published | Role |
| --- | --- | --- |
| `threatflux-atlassian-sdk` | crates.io | Transport, authentication, host policy, retries and typed calls. The other crates reach Atlassian only through it. |
| `threatflux-atlassian-cli` | crates.io | The `tflux-atlassian` binary. Uses the SDK's `full` feature set, because it encrypts and decrypts credentials. |
| `threatflux-atlassian-action` | No | The GitHub Action, built from `action.Dockerfile`. Links the SDK without `encrypted-env`, so FluxEncrypt and RSA stay out of its image; `scripts/check_dep_gate.py` enforces that. |
| `threatflux-atlassian-testkit` | No | Fixtures and mock servers for the tests of the other three. It does not depend on the SDK, which avoids a dependency cycle. |

## SDK decisions

- **REST v3 is an addition.** `client.v3()` has its own types, and the v2 methods and types keep their shape. The two
  versions disagree about descriptions, comments and search pages, so one set of types would not fit both.
- **The environment cannot weaken transport security.** Plain HTTP, disabled certificate verification and an extra trust
  root need a code call or a CLI flag. See the [configuration reference](SDK_CONFIGURATION.md#what-the-environment-may-not-relax).
- **Only reads are retried.** A write whose reply is lost may have happened, so the caller has to look before sending it
  again. The Action does this for issue creation.
- **Error bodies are opt-in.** They can hold tenant data, so by default errors and logs carry only metadata.

## Action: identity and reconciliation

Jira Cloud has no create-if-absent call and no unique constraint, so the Action searches by label before it creates.
The label scheme, the single lookup query and the ranking of its results are documented in
[`rules/dedupe.rs`](../crates/threatflux-atlassian-action/src/rules/dedupe.rs).

Two deliveries that run at the same moment can both find nothing and both create an issue. If that matters to a consumer,
the workflow has to prevent it with a `concurrency:` group for the GitHub issue; the Action cannot. A delivery that
follows a create within seconds can miss it too, because Jira's search index has to catch up first.

What the Action does to an issue that exists is in
[`reconcile.rs`](../crates/threatflux-atlassian-action/src/reconcile.rs), and the
[usage guide](USAGE.md#updating-the-issue-that-exists) says what each setting changes. It follows these rules, because
Jira's search index can lag behind a write:

- The search only names candidates: the rows whose labels or exact summary match the rule. Rows that merely share words
  with the summary are dropped unread. Before anything is written, each candidate is read, and the reads decide which
  one the delivery goes to and which ones are duplicates. If the one the search put first no longer matches, or matches
  only on a lower rung than the search said, the run fails and changes nothing. The same goes for an answer without an
  issue's labels, summary or status category: a missing field is not an empty one.
- One row is no proof that there is no duplicate. No run removes a canonical label unless it sees at least two issues
  that carry it.
- If the search after an uncertain create does not return the new issue, the run reports that and changes nothing.
- When two or more issues carry the label, the lowest numeric Jira ID keeps it. A pass that may write demotes the
  others: one edit renames their label to a duplicate label and links them to the winner. It never closes or deletes an
  issue.
- A delivery goes to the lowest copy that is still open. If that is not the lowest of all, nothing is demoted, so two
  runs that disagree about a status cannot strip the label from both.
- A comment marker is derived from the source event, not from the rendered text, which Jira may change. Every candidate
  is checked for it, even if its labels have changed since the search was indexed, so a repeated delivery does not
  comment twice. Two deliveries at the same moment still can, and so can a repeat of one that is recorded only on an
  issue that has been labelled a duplicate since.
- An issue property holds the time of the event that the fields were last written from. An update skips the field
  rewrite when Jira holds a later time for the same GitHub issue. GitHub gives whole seconds, so two edits can share a
  time, and re-running the first can restore its older fields. The property is part of the create or the edit that
  writes the fields, so Jira cannot hold one without the other. With several candidates, the newest event on any of them
  counts, even if its labels have changed since, and a copy that holds one is demoted only once the first issue shows an
  equal or later `updated_at` of the same GitHub issue. For the same reason, of two edits within one second, a copy with
  the later can be demoted. Where two GitHub issues share one Jira issue, only the one that wrote last is remembered.
  The lookup stays on the label: Jira indexes properties for search only when an app declares them.
- An older label can name several GitHub issues. It claims nothing that carries another issue's canonical label. Two
  GitHub issues that adopt one Jira issue at the same moment can still both put their label on it.

## Container images

`Dockerfile` (the CLI) and `action.Dockerfile` (the Action) build static musl binaries and copy them, `tini`, the CA
certificates and the build records into an empty `scratch` image. The binaries use rustls and need no shell or shared library, so the images
carry no glibc, zlib or GCC runtime and none of the advisories against those packages. The build fails if either binary
has a dynamic dependency, or if the linker picks any musl other than the one that Alpine maintains.

An image scanner finds no packages in such an image, so an empty scan does not cover the linked code. `cargo audit` and
`cargo deny` check the Rust dependencies, and `native-build.txt` under `/usr/share/doc/` in the image records the musl,
`tini` and compiler versions.
