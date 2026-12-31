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
the workflow has to prevent it with a `concurrency:` group for the GitHub issue; the Action cannot.

The keys listed under
[Accepted by the schema, rejected until a later milestone](USAGE.md#accepted-by-the-schema-rejected-until-a-later-milestone)
wait for a reconciliation engine, called M4 in the code and in the error messages. It is not written yet. These rules
were settled for it, because Jira's search index can lag behind a create:

- One row is no proof that there is no duplicate. No run removes a canonical label unless it sees at least two issues
  that carry it.
- If a search after a create does not return the new issue, the search is not trustworthy yet. Report that and change
  nothing.
- When two or more issues carry the label, the lowest numeric Jira ID wins. Every pass that sees them demotes the others:
  it drops their label and links them to the winner. It never closes or deletes an issue.
- A comment marker is derived from the source event, not from the rendered text, which Jira may change. That stops a
  repeated delivery from commenting twice, but not two deliveries at the same moment.
- Issue properties can store state, but the lookup stays on the label: Jira indexes properties for search only when an app
  declares them.

## Container images

`Dockerfile` (the CLI) and `action.Dockerfile` (the Action) build static musl binaries and copy them, `tini`, the CA
certificates and the build records into an empty `scratch` image. The binaries use rustls and need no shell or shared library, so the images
carry no glibc, zlib or GCC runtime and none of the advisories against those packages. The build fails if either binary
has a dynamic dependency, or if the linker picks any musl other than the one that Alpine maintains.

An image scanner finds no packages in such an image, so an empty scan does not cover the linked code. `cargo audit` and
`cargo deny` check the Rust dependencies, and `native-build.txt` under `/usr/share/doc/` in the image records the musl,
`tini` and compiler versions.
