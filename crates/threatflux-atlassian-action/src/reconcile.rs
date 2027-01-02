//! What a rule does to a Jira issue that already exists for a delivery.
//!
//! [`rank_candidates`](crate::rules::dedupe::rank_candidates) says which issues a
//! delivery may belong to. This module acts on one, as far as the rule allows:
//! `on_existing` rewrites the issue's fields, adds a comment or does both, and
//! `migration.adopt` moves the issue onto the label this Action writes today. A
//! rule that sets neither never gets here.
//!
//! # The issue is read before it is written
//!
//! The lookup is a search, and Jira's search index can lag behind the issues. So
//! the issue is fetched first, and its labels and status are taken from that
//! read. If the issue no longer matches, or matches on less than the search said
//! (its label is gone and only the summary is left), nothing is changed and the
//! run fails: the search result cannot be trusted yet.
//!
//! Another candidate can match on more than the search said, because a run that
//! just finished put the label on it. So every candidate is read, and only what
//! the reads say decides where the delivery goes and which copies are
//! duplicates.
//!
//! # A run that is repeated, or comes late
//!
//! A re-run sends the payload of the original event, so it can carry an older
//! state of the GitHub issue than Jira already shows. So the event's
//! `updated_at` is stored in an issue property, and an update from an event
//! with an earlier time is left out. GitHub gives whole seconds, so two edits
//! can share a time, and re-running the first can restore its older fields. An
//! event on any other candidate counts too, whatever labels the fresh read
//! shows on it: which of them a delivery goes to can change between runs, for
//! example when somebody reopens one. The property travels in the request that
//! writes the fields, the create as well as the edit, so Jira cannot hold one
//! without the other. An issue that two GitHub issues share holds only the
//! event of the one that wrote last, so an older event of the other is not
//! recognised there.
//!
//! Each comment ends with a marker derived from the GitHub event, and a
//! delivery whose marker is already on any candidate adds none. That covers a
//! re-run. It does not cover two runs of one delivery at the same moment, which
//! both look before either has written, nor a marker on an issue that has been
//! labelled a duplicate since, because that one is no candidate any more.
//!
//! A candidate is a row whose labels or exact summary matched the rule in the
//! search result. Jira's text search also returns rows that merely share words
//! with the summary. Those are dropped before the reads, so what is stored on one
//! of them is never seen.
//!
//! # Duplicates
//!
//! Two deliveries at the same moment can each create an issue. The next delivery
//! that sees both settles it: the lowest numeric Jira id keeps the identity
//! label, and the others get a label that says they are duplicates in its place
//! and a link to it. Both changes travel in one request, so a site that refuses
//! the link keeps the label. No issue is closed or deleted.
//!
//! An open copy is preferred over a resolved one as the target of a delivery,
//! because somebody closed the other. A copy with a higher id than one that is
//! left alone never takes the label away from it, so two runs that disagree about
//! the status cannot strip both. A copy also keeps its label while it shows an
//! event that the first issue has not caught up with, because that event is what
//! stops older ones. Caught up means an equal or later `updated_at`. That does
//! not prove it is the same event: GitHub gives whole seconds, so two edits
//! within one look alike here.

use crate::config::RuleConfig;
use crate::github::GitHubIssueEvent;
use crate::jira::{build_create_issue_request, source_property, truncate_chars, SourceEvent};
use crate::output::preview;
use crate::rules::dedupe::{duplicate_label, Candidate, LadderTier, LookupPlan};
use crate::rules::RuleMatch;
use anyhow::{Context as _, Result};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use threatflux_atlassian_sdk::adf::text_to_adf;
use threatflux_atlassian_sdk::v3::{
    V3CommentOrder, V3GetCommentsOptions, V3GetIssueOptions, V3UpdateIssueRequest,
};
use threatflux_atlassian_sdk::AtlassianClient;

/// What every delivery marker starts with.
const MARKER_PREFIX: &str = "tflux-delivery-";

/// Hex characters of the digest a marker keeps.
const MARKER_HEX_CHARS: usize = 20;

/// Comments asked for per page while looking for a marker.
const COMMENT_PAGE_SIZE: u32 = 100;

/// The link type a demoted duplicate gets. Jira Cloud ships it on every site; it
/// reads "duplicates" from the issue that carries it.
const DUPLICATE_LINK_TYPE: &str = "Duplicate";

/// Longest event value a comment quotes, in characters.
const MAX_QUOTED_CHARS: usize = 255;

/// One delivery, and the rule that matched it.
#[derive(Clone, Copy)]
pub(crate) struct Delivery<'a> {
    pub(crate) rule: &'a RuleConfig,
    pub(crate) event: &'a GitHubIssueEvent,
    pub(crate) rule_match: &'a RuleMatch,
}

/// What [`apply`] did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Reconciled {
    /// The issue the delivery went to.
    pub(crate) issue_key: String,
    /// Whether any Jira issue was changed.
    pub(crate) changed: bool,
}

/// A candidate, as Jira holds it now.
struct Target<'a> {
    candidate: &'a Candidate,
    /// The rung it matches on now. `None` when the rule no longer claims it: no
    /// delivery goes there, but what it says about past ones still holds.
    tier: Option<LadderTier>,
    labels: Vec<String>,
    resolved: bool,
}

impl Target<'_> {
    /// Lower is better: the rung, then open before resolved, then the lowest id.
    ///
    /// An open issue wins only over others on its own rung: a lower rung is a
    /// weaker claim, and another issue being closed does not make it stronger.
    /// One that matches nothing comes last.
    fn rank(&self) -> (bool, Option<(u8, usize)>, bool, i64) {
        let order = self.tier.as_ref().map(LadderTier::order);
        (order.is_none(), order, self.resolved, self.id())
    }

    /// Whether the issue still matches on the rung the search found it on, or on
    /// a better one.
    fn holds_its_rung(&self) -> bool {
        self.tier
            .as_ref()
            .is_some_and(|tier| tier.order() <= self.candidate.tier.order())
    }

    fn is_canonical(&self) -> bool {
        self.tier == Some(LadderTier::Canonical)
    }

    /// The numeric id. One that did not parse sorts last, as in the search.
    fn id(&self) -> i64 {
        self.candidate.issue_id.unwrap_or(i64::MAX)
    }
}

/// Applies the rule's policy to the issue the delivery belongs to.
///
/// `candidates` are ranked, and there is at least one.
///
/// # Errors
///
/// The issue cannot be read, no longer carries what the lookup matched, or
/// refuses the update or the comment. A duplicate that cannot be demoted is
/// logged instead, because the delivery itself is recorded by then and the next
/// one tries again.
pub(crate) async fn apply(
    client: &AtlassianClient,
    delivery: Delivery<'_>,
    plan: &LookupPlan,
    candidates: &[Candidate],
) -> Result<Reconciled> {
    let rule = delivery.rule;
    let targets = read_targets(client, plan, candidates).await?;
    let (target, others) = targets
        .split_first()
        .context("No existing Jira issue to reconcile the delivery with")?;
    let key = target.candidate.issue_key.as_str();
    let mut reconciled = Reconciled {
        issue_key: key.to_owned(),
        changed: false,
    };

    if target.resolved && !rule.reconciles_resolved_issues() {
        tracing::info!("The existing Jira issue is resolved, so nothing was written to it");
        return Ok(reconciled);
    }

    // Any candidate can hold a later event, and an older state must not be
    // written here because the newer one went to another issue.
    let ours = SourceEvent::of(delivery.event);
    let mut superseded = false;
    if let Some(ours) = ours.as_ref().filter(|_| rule.updates_existing()) {
        for candidate in &targets {
            superseded |= stored_source(client, &candidate.candidate.issue_key)
                .await?
                .is_some_and(|stored| stored.supersedes(ours));
        }
    }
    if superseded {
        tracing::warn!(
            "Jira already shows a newer state of the GitHub issue, so this older delivery did not rewrite any fields"
        );
    }
    let rewrites = rule.updates_existing() && !superseded;
    let update = build_update(delivery, plan, &target.labels, rewrites)?;
    if !update.is_empty() {
        client
            .v3()
            .update_issue(key, update)
            .await
            .context("Could not update the existing Jira issue; the delivery can be run again")?;
        reconciled.changed = true;
    }

    if rule.comments_on_existing() {
        reconciled.changed |= comment_once(client, delivery, key, others).await?;
    }

    // Only a canonical one is a copy that may lose its label: an older label can
    // name another GitHub issue. Only the lowest id takes the label from others.
    // See the module docs.
    let mut copies = others
        .iter()
        .filter(|other| other.is_canonical())
        .peekable();
    if copies.peek().is_some() && copies.clone().all(|copy| target.id() < copy.id()) {
        for copy in copies {
            let written = ours.as_ref().filter(|_| rewrites);
            match settle_copy(client, rule, plan.canonical_label(), copy, key, written).await {
                Ok(demoted) => reconciled.changed |= demoted,
                Err(error) => tracing::warn!(
                    reason = %format!("{error:#}"),
                    "a second Jira issue carries the same identity label and could not be marked as a duplicate; the next delivery tries again"
                ),
            }
        }
    }

    Ok(reconciled)
}

/// Every candidate as Jira holds it now, best first. The first is one the rule
/// still claims.
///
/// All of them are read, even when the first looks settled. The search may have
/// ranked an issue too low that holds the canonical label by now, and that one
/// decides both where the delivery goes and who keeps the label.
///
/// The ranking is what the search said. When the issue it put first lost the
/// label it was ranked by, another issue may carry that label now, so the run
/// fails instead of going on with what is left.
async fn read_targets<'a>(
    client: &AtlassianClient,
    plan: &LookupPlan,
    candidates: &'a [Candidate],
) -> Result<Vec<Target<'a>>> {
    let mut targets = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let issue = read_issue(client, &candidate.issue_key).await?;
        let target = Target {
            candidate,
            tier: plan.tier_of(&issue.labels, Some(&issue.summary)),
            labels: issue.labels,
            resolved: issue.resolved,
        };
        if targets.is_empty() && !target.holds_its_rung() {
            anyhow::bail!(
                "Jira's search returned {}, but the issue itself no longer carries what it was \
                 found by. Nothing was changed; run the delivery again once Jira's index has \
                 caught up",
                preview(&candidate.issue_key)
            );
        }
        targets.push(target);
    }
    targets.sort_by_key(Target::rank);
    Ok(targets)
}

/// What one read has to say about an issue before anything is decided on it.
struct IssueState {
    summary: String,
    labels: Vec<String>,
    /// Whether the status is in Jira's `done` category.
    ///
    /// The category and not the status name or the resolution: names are chosen
    /// per project, and not every project sets a resolution when an issue is
    /// closed.
    resolved: bool,
}

/// Reads `key`, or fails when the answer leaves one of the fields out.
///
/// A missing field is not an empty one. Without its labels an issue could belong
/// to another GitHub issue, and without its status it could be a closed copy.
async fn read_issue(client: &AtlassianClient, key: &str) -> Result<IssueState> {
    let options = V3GetIssueOptions::new().with_fields(["summary", "labels", "status"]);
    let fields = client
        .v3()
        .get_issue_with(key, &options)
        .await
        .with_context(|| {
            format!(
                "Could not read the existing Jira issue {}, so it was not changed",
                preview(key)
            )
        })?
        .fields;
    let category = fields
        .status
        .and_then(|status| status.status_category)
        .and_then(|category| category.key);
    let (Some(summary), Some(labels), Some(category)) = (fields.summary, fields.labels, category)
    else {
        anyhow::bail!(
            "Jira answered for {} without its summary, labels or status category, so it was not \
             changed",
            preview(key)
        );
    };
    Ok(IssueState {
        summary,
        labels,
        resolved: category == "done",
    })
}

/// The event the fields of `key` were last written from, if the issue says so.
async fn stored_source(client: &AtlassianClient, key: &str) -> Result<Option<SourceEvent>> {
    let property = client
        .v3()
        .get_property(key, &source_property()?)
        .await
        .context("Could not read which event the Jira issue was last updated from")?;
    let Some(property) = property else {
        return Ok(None);
    };
    anyhow::ensure!(
        !property.value.is_null(),
        "Jira answered without the value of the property that says which event {} was last updated \
         from",
        preview(key)
    );
    // Anything else is not what this Action stores. The next update replaces it.
    Ok(serde_json::from_value(property.value).ok())
}

/// The one edit the target gets: the rule's fields, the identity label, or both.
///
/// `summary`, `description` and `priority` are what the rule renders from the
/// event, so they are set. The project, the issue type, the assignee and the
/// status stay as people left them. Labels are added and removed one by one, so
/// a label somebody put on the issue survives.
fn build_update(
    delivery: Delivery<'_>,
    plan: &LookupPlan,
    labels: &[String],
    rewrites: bool,
) -> Result<V3UpdateIssueRequest> {
    let Delivery {
        rule,
        event,
        rule_match,
    } = delivery;
    let mut request = V3UpdateIssueRequest::new();
    let mut label_operations = Vec::new();

    if rewrites {
        let create = build_create_issue_request(rule, event, rule_match)?;
        request.properties = create.properties;
        let fields = create.fields;
        // `null` clears the field. A create leaves the key out instead, but here
        // that would keep a text the rule no longer renders.
        let description = match fields.description {
            Some(description) => serde_json::to_value(description.into_wire()?)?,
            None => Value::Null,
        };
        request = request
            .with_field("summary", fields.summary)
            .with_field("description", description)
            .with_field("priority", serde_json::to_value(fields.priority)?);

        label_operations.extend(
            rule.jira
                .labels
                .iter()
                .filter(|label| !labels.contains(label))
                .map(|label| json!({"add": label})),
        );
    }

    if rule.migration.adopt {
        let canonical = plan.canonical_label();
        if !labels.iter().any(|label| label == canonical) {
            label_operations.push(json!({"add": canonical}));
        }
        // An older label has to go. It can name several GitHub issues at once, and
        // an issue that kept it could be found through it by the next one.
        label_operations.extend(
            plan.labels()
                .iter()
                .map(|entry| &entry.label)
                .filter(|label| *label != canonical && labels.contains(label))
                .map(|label| json!({"remove": label})),
        );
    }

    if !label_operations.is_empty() {
        request = request.with_update("labels", label_operations);
    }
    Ok(request)
}

/// Comments on `key` unless this delivery already commented there or on one of
/// the other candidates. Returns whether it posted.
async fn comment_once(
    client: &AtlassianClient,
    delivery: Delivery<'_>,
    key: &str,
    others: &[Target<'_>],
) -> Result<bool> {
    let marker = delivery_marker(delivery.event)?;
    let other_keys = others
        .iter()
        .map(|other| other.candidate.issue_key.as_str());
    for key in std::iter::once(key).chain(other_keys) {
        if has_marker(client, key, &marker).await? {
            tracing::info!("This delivery is already recorded in a comment on a Jira issue");
            return Ok(false);
        }
    }

    client
        .v3()
        .add_comment(key, text_to_adf(&comment_text(delivery, &marker)))
        .await
        .context(
            "Could not confirm the comment on the existing Jira issue; running the delivery again \
             is safe, because it looks for the comment first",
        )?;
    Ok(true)
}

/// Whether a comment on `key` carries `marker`, newest first.
///
/// "No" needs an answer that shows what the comments say, so one that leaves out
/// the list, a body or the count is an error. A count higher than what Jira serves is not:
/// it can include comments this account may not see, and those are not its own.
async fn has_marker(client: &AtlassianClient, key: &str, marker: &str) -> Result<bool> {
    let mut options = V3GetCommentsOptions::new()
        .with_max_results(COMMENT_PAGE_SIZE)
        .with_order(V3CommentOrder::CreatedDescending);
    loop {
        let page =
            client.v3().get_comments(key, &options).await.context(
                "Could not read the comments of the existing Jira issue, so none was added",
            )?;
        let complete = page.comments_returned()
            && page.total.is_some()
            && page.comments.iter().all(|comment| comment.body.is_some());
        for comment in &page.comments {
            // The marker is plain ASCII with nothing JSON escapes, so it reads
            // the same inside the serialized body whatever node holds it.
            if serde_json::to_string(&comment.body)?.contains(marker) {
                return Ok(true);
            }
        }
        anyhow::ensure!(
            complete,
            "Jira did not return every comment of {}, so none was added",
            preview(key)
        );
        match page.next_start_at() {
            Some(next) => options = options.with_start_at(next),
            None => return Ok(false),
        }
    }
}

/// The marker for the delivery `event` came from.
///
/// A digest over what the payload says happened, so a re-run of one workflow run
/// yields the same marker and a later edit of the issue yields another. It is
/// taken from the event and never from the rendered comment, which Jira may
/// store differently from what it was sent.
fn delivery_marker(event: &GitHubIssueEvent) -> Result<String> {
    // A JSON array rather than a joined string, so that no two different events
    // can spell the same preimage.
    let preimage = serde_json::to_vec(&json!([
        event.repository.id,
        event.issue.id,
        event.action,
        event.issue.updated_at,
        event.issue.state,
        event.issue.title,
        event.issue.body,
    ]))?;
    let digest = hex::encode(Sha256::digest(&preimage));
    Ok(format!("{MARKER_PREFIX}{}", &digest[..MARKER_HEX_CHARS]))
}

/// What a comment says. Every value from the event is bounded, so the marker on
/// the last line is never cut off.
fn comment_text(delivery: Delivery<'_>, marker: &str) -> String {
    let Delivery {
        event, rule_match, ..
    } = delivery;
    let quoted = |value: &str| truncate_chars(value, MAX_QUOTED_CHARS);
    format!(
        "GitHub issue {}#{} was {}.\n\nTitle: {}\nSeverity: {}\n{}\n\n{marker}",
        quoted(&event.repository.full_name),
        event.issue.number,
        quoted(&event.action),
        quoted(&event.issue.title),
        quoted(&rule_match.severity_title),
        event.issue.html_url,
    )
}

/// Demotes `copy`, unless it shows an event that `winner` has not caught up with.
///
/// `written` is the event this run wrote to `winner`, if it did. Otherwise the
/// issue itself says which one it shows.
async fn settle_copy(
    client: &AtlassianClient,
    rule: &RuleConfig,
    label: &str,
    copy: &Target<'_>,
    winner: &str,
    written: Option<&SourceEvent>,
) -> Result<bool> {
    if let Some(held) = stored_source(client, &copy.candidate.issue_key).await? {
        let caught_up = match written {
            Some(written) => written.covers(&held),
            None => stored_source(client, winner)
                .await?
                .is_some_and(|shown| shown.covers(&held)),
        };
        if !caught_up {
            tracing::info!(
                "A second Jira issue with the same identity label shows an event that the first does not, so it keeps the label until an update reaches the first"
            );
            return Ok(false);
        }
    }
    demote(client, rule, label, copy.candidate, winner).await
}

/// Turns the identity label of `duplicate` into a duplicate label and links the
/// issue to `winner`.
///
/// Returns `false` when there is nothing to do: the issue no longer carries the
/// label, because another run got there first and the search result was behind, or
/// it is resolved and the rule leaves resolved issues alone.
async fn demote(
    client: &AtlassianClient,
    rule: &RuleConfig,
    label: &str,
    duplicate: &Candidate,
    winner: &str,
) -> Result<bool> {
    let issue = read_issue(client, &duplicate.issue_key).await?;
    if issue.resolved && !rule.reconciles_resolved_issues() {
        return Ok(false);
    }
    if !issue.labels.iter().any(|value| value == label) {
        return Ok(false);
    }

    // `outwardIssue` on the edited issue reads as "this issue duplicates that one".
    let request = V3UpdateIssueRequest::new()
        .with_update(
            "labels",
            json!([{"add": duplicate_label(label)}, {"remove": label}]),
        )
        .with_update(
            "issuelinks",
            json!([{"add": {
                "type": {"name": DUPLICATE_LINK_TYPE},
                "outwardIssue": {"key": winner},
            }}]),
        );
    client
        .v3()
        .update_issue(&duplicate.issue_key, request)
        .await?;
    tracing::info!("A second Jira issue with the same identity label is now marked as a duplicate");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{delivery_marker, MARKER_PREFIX};
    use crate::config::{load_config_from_str, RuleConfig};
    use crate::github::{load_issue_event_from_str, GitHubIssueEvent};
    use crate::jira::SOURCE_PROPERTY;
    use crate::rules::dedupe::{canonical_label, duplicate_label, v0_label};
    use crate::rules::evaluate_rule;
    use crate::{run_rule, ActionOutcome};
    use serde_json::{json, Value};
    use threatflux_atlassian_sdk::{AtlassianClient, AtlassianConfig, HostPolicy};
    use threatflux_atlassian_testkit::fixtures;
    use threatflux_atlassian_testkit::jira_mock::{JiraMock, RecordedRequest, Step};

    const SEARCH: &str = "/rest/api/3/search/jql";
    const CREATE: &str = "/rest/api/3/issue";
    const PREFIX: &str = "dependabot-alert";

    /// The shipped rule with `policy` appended to it.
    fn rule(policy: &str) -> RuleConfig {
        let yaml = format!("{}\n{policy}", fixtures::action_config("dependabot-high"));
        load_config_from_str(&yaml)
            .unwrap_or_else(|error| panic!("{policy} should load: {error:#}"))
            .rules
            .remove(0)
    }

    fn event() -> GitHubIssueEvent {
        load_issue_event_from_str(
            "issues",
            &fixtures::github_event_with_issue_body(
                "issues-opened-dependabot-high",
                "Severity: high\nPackage: foo",
            ),
        )
        .unwrap()
    }

    fn canonical() -> String {
        canonical_label(PREFIX, &event().identity())
    }

    fn legacy(rule: &RuleConfig) -> String {
        v0_label(PREFIX, &rule.jira.dedupe.fields, &event()).unwrap()
    }

    fn summary(rule: &RuleConfig) -> String {
        let matched = evaluate_rule(rule, &event()).unwrap().unwrap();
        crate::jira::render_summary(rule, &event(), &matched).unwrap()
    }

    fn path_of(key: &str) -> String {
        format!("/rest/api/3/issue/{key}")
    }

    fn property_of(key: &str) -> String {
        format!("/rest/api/3/issue/{key}/properties/{SOURCE_PROPERTY}")
    }

    fn comments_of(key: &str) -> String {
        format!("/rest/api/3/issue/{key}/comment")
    }

    /// One issue, as both the search and the issue read answer with it.
    fn issue(id: u64, labels: &[&str], status_category: &str) -> Value {
        json!({
            "id": id.to_string(),
            "key": format!("KAN-{id}"),
            "fields": {
                "summary": "an older summary",
                "labels": labels,
                "status": {"name": "any", "statusCategory": {"key": status_category}},
            },
        })
    }

    /// A Jira that holds `issues`, takes every edit and has no comments yet.
    async fn jira_with(issues: &[Value]) -> JiraMock {
        let created = Step::json(201, &json!({"id": "99", "key": "KAN-99"}));
        jira_that_answers(vec![hits(issues)], created, issues).await
    }

    fn hits(issues: &[Value]) -> Step {
        Step::json(200, &json!({"issues": issues, "isLast": true}))
    }

    /// The same Jira, with a search and a create that need not agree with what
    /// it holds. The first answer mounted for a route wins, so a test that needs
    /// another one cannot add it later.
    async fn jira_that_answers(searches: Vec<Step>, create: Step, issues: &[Value]) -> JiraMock {
        let mock = JiraMock::start().await;
        mock.script("POST", SEARCH, searches).await;
        mock.stub("POST", CREATE, create).await;
        for issue in issues {
            let key = issue["key"].as_str().unwrap();
            mock.stub("GET", &path_of(key), Step::json(200, issue))
                .await;
            mock.stub("PUT", &path_of(key), Step::status(204)).await;
            mock.stub(
                "GET",
                &comments_of(key),
                Step::json(200, &json!({"comments": [], "startAt": 0, "total": 0})),
            )
            .await;
            mock.stub(
                "POST",
                &comments_of(key),
                Step::json(201, &json!({"id": "1"})),
            )
            .await;
        }
        mock
    }

    async fn run(
        mock: &JiraMock,
        rule: &RuleConfig,
        event: &GitHubIssueEvent,
    ) -> anyhow::Result<ActionOutcome> {
        let client = AtlassianClient::new(
            AtlassianConfig::builder()
                .base_url(mock.uri())
                .username("action@example.com")
                .api_token("inert-test-token")
                .host_policy(HostPolicy::Loopback)
                .build()
                .unwrap(),
        )
        .unwrap();
        let matched = evaluate_rule(rule, event).unwrap().unwrap();
        run_rule(&client, rule, event, &matched).await
    }

    /// Every request that could have changed something in Jira, in order.
    async fn writes(mock: &JiraMock) -> Vec<RecordedRequest> {
        mock.journal()
            .await
            .into_iter()
            .filter(|request| request.method != "GET" && request.path != SEARCH)
            .collect()
    }

    fn sent(requests: &[RecordedRequest]) -> Vec<(String, String)> {
        requests
            .iter()
            .map(|request| (request.method.clone(), request.path.clone()))
            .collect()
    }

    #[tokio::test]
    async fn update_rewrites_the_rendered_fields_and_leaves_the_rest_alone() {
        let rule = rule("    on_existing: update\n");
        let mock = jira_with(&[issue(7, &[&canonical(), "security", "triaged"], "new")]).await;

        let outcome = run(&mock, &rule, &event()).await.unwrap();

        assert!(outcome.updated && outcome.deduped && !outcome.created);
        assert_eq!(outcome.jira_issue_key.as_deref(), Some("KAN-7"));
        let writes = writes(&mock).await;
        assert_eq!(sent(&writes), [("PUT".to_string(), path_of("KAN-7"))]);

        let body = writes[0].body_json().unwrap();
        let fields = body["fields"].as_object().unwrap();
        // Nothing a person may have changed since: no assignee, type or project.
        assert_eq!(
            fields.keys().collect::<Vec<_>>(),
            ["description", "priority", "summary"]
        );
        assert_eq!(fields["summary"], summary(&rule));
        assert_eq!(fields["priority"], json!({"name": "High"}));
        assert_eq!(fields["description"]["type"], "doc");
        assert!(fields["description"].to_string().contains("Package: foo"));
        // `security` is there already, and `triaged` is somebody else's.
        assert_eq!(
            body["update"],
            json!({"labels": [{"add": "dependabot"}]}),
            "labels are added one by one, never replaced"
        );
        assert_eq!(
            body["properties"],
            json!([{
                "key": SOURCE_PROPERTY,
                "value": {"issueId": 2_147_000_001_u64, "updatedAt": "2026-05-04T12:41:07Z"},
            }])
        );
    }

    #[tokio::test]
    async fn an_older_event_does_not_undo_a_newer_update() {
        let rule = rule("    on_existing: update_and_comment\n    migration:\n      adopt: true\n");
        let old = legacy(&rule);
        for (issue_id, updated_at, rewrites) in [
            (2_147_000_001_u64, "2026-05-04T12:41:08Z", false),
            // The same event again, and an older one before it.
            (2_147_000_001, "2026-05-04T12:41:07Z", true),
            (2_147_000_001, "2026-05-04T12:41:06Z", true),
            // Under `identity: fields` two GitHub issues can share a Jira issue.
            (5, "2026-05-04T12:41:08Z", true),
            (2_147_000_001, "no time at all", true),
        ] {
            let mock = jira_with(&[issue(7, &[&old], "new")]).await;
            mock.stub(
                "GET",
                &property_of("KAN-7"),
                Step::json(
                    200,
                    &json!({
                        "key": SOURCE_PROPERTY,
                        "value": {"issueId": issue_id, "updatedAt": updated_at},
                    }),
                ),
            )
            .await;

            assert!(run(&mock, &rule, &event()).await.unwrap().updated);

            let writes = writes(&mock).await;
            assert_eq!(
                sent(&writes),
                [
                    ("PUT".to_string(), path_of("KAN-7")),
                    ("POST".to_string(), comments_of("KAN-7")),
                ],
                "the label and the comment do not depend on the order: {updated_at}"
            );
            for member in ["fields", "properties"] {
                assert_eq!(
                    writes[0].body_json().unwrap().get(member).is_some(),
                    rewrites,
                    "{member} {issue_id} {updated_at}"
                );
            }
        }
    }

    #[tokio::test]
    async fn an_older_event_run_again_rolls_back_neither_a_create_nor_an_update() {
        let rule = rule("    on_existing: update\n");
        let found = issue(7, &[&canonical()], "new");
        let found = std::slice::from_ref(&found);
        let mut newer = event();
        newer.issue.updated_at = Some("2026-05-04T12:50:00Z".to_string());

        for (name, searches, create, written) in [
            ("create", vec![hits(&[])], 201, "POST"),
            ("lost create", vec![hits(&[]), hits(found)], 503, "POST"),
            ("update", vec![hits(found)], 400, "PUT"),
        ] {
            let answer = Step::json(create, &json!({"id": "7", "key": "KAN-7"}));
            let mock = jira_that_answers(searches, answer, found).await;
            let outcome = run(&mock, &rule, &newer).await.unwrap();
            assert_eq!(outcome.jira_issue_key.as_deref(), Some("KAN-7"), "{name}");

            // One request, so Jira holds the fields and their event, or neither.
            let writes_of_newer = writes(&mock).await;
            assert_eq!(writes_of_newer.len(), 1, "{name}");
            assert_eq!(writes_of_newer[0].method, written, "{name}");
            let body = writes_of_newer[0].body_json().unwrap();
            assert!(body["fields"]["summary"].is_string(), "{name}");
            let stored = &body["properties"][0];
            assert_eq!(stored["key"], SOURCE_PROPERTY, "{name}");

            let mock = jira_with(found).await;
            mock.stub("GET", &property_of("KAN-7"), Step::json(200, stored))
                .await;
            let outcome = run(&mock, &rule, &event()).await.unwrap();
            assert!(outcome.deduped && !outcome.updated, "{name}");
            assert!(writes(&mock).await.is_empty(), "{name}");
        }
    }

    #[tokio::test]
    async fn a_create_stores_its_event_only_for_a_rule_that_updates_issues() {
        for (policy, stores) in [
            ("", false),
            ("    on_existing: comment\n", false),
            ("    on_existing: update\n", true),
        ] {
            let mock = jira_with(&[]).await;
            run(&mock, &rule(policy), &event()).await.unwrap();

            let body = writes(&mock).await[0].body_json().unwrap();
            assert_eq!(body.get("properties").is_some(), stores, "{policy}");
        }
    }

    #[tokio::test]
    async fn an_update_whose_description_renders_to_nothing_clears_the_field() {
        let mut rule = rule("    on_existing: update\n");
        rule.jira.description = " ".to_string();
        let mock = jira_with(&[issue(
            7,
            &[&canonical(), "dependabot", "security"],
            "indeterminate",
        )])
        .await;

        run(&mock, &rule, &event()).await.unwrap();

        let body = writes(&mock).await[0].body_json().unwrap();
        assert_eq!(body["fields"].get("description"), Some(&Value::Null));
        assert_eq!(body.get("update"), None, "every label is there already");
    }

    #[tokio::test]
    async fn comment_records_a_delivery_once_even_when_it_runs_again() {
        let rule = rule("    on_existing: comment\n");
        let mock = jira_with(&[issue(7, &[&canonical()], "new")]).await;

        assert!(run(&mock, &rule, &event()).await.unwrap().updated);
        let first = writes(&mock).await;
        assert_eq!(
            sent(&first),
            [("POST".to_string(), comments_of("KAN-7"))],
            "a comment policy edits no field"
        );
        let posted = first[0].body_json().unwrap();
        let text = posted["body"].to_string();
        for expected in [
            "GitHub issue ThreatFlux/demo#1 was opened.",
            "Title: Bump foo",
            "Severity: High",
            "https://github.com/ThreatFlux/demo/issues/1",
            &delivery_marker(&event()).unwrap(),
        ] {
            assert!(text.contains(expected), "{expected} is missing: {text}");
        }

        // The same delivery again, now that Jira holds the comment. It sits on
        // the second page, so the scan has to walk there.
        let rerun = JiraMock::start().await;
        rerun
            .stub(
                "POST",
                SEARCH,
                Step::json(
                    200,
                    &json!({"issues": [issue(7, &[&canonical()], "new")], "isLast": true}),
                ),
            )
            .await;
        rerun
            .stub(
                "GET",
                &path_of("KAN-7"),
                Step::json(200, &issue(7, &[&canonical()], "new")),
            )
            .await;
        rerun
            .script(
                "GET",
                &comments_of("KAN-7"),
                vec![
                    Step::json(
                        200,
                        &json!({"comments": [{"id": "2", "body": "from v2"}], "startAt": 0, "total": 2}),
                    ),
                    Step::json(
                        200,
                        &json!({"comments": [{"id": "1", "body": posted["body"]}], "startAt": 1, "total": 2}),
                    ),
                ],
            )
            .await;
        let outcome = run(&rerun, &rule, &event()).await.unwrap();
        assert!(outcome.deduped && !outcome.updated);
        assert!(writes(&rerun).await.is_empty());
        let scans: Vec<_> = rerun
            .journal()
            .await
            .into_iter()
            .filter(|request| request.path == comments_of("KAN-7"))
            .map(|request| request.query.unwrap_or_default())
            .collect();
        assert_eq!(scans.len(), 2);
        assert!(scans[0].contains("orderBy=-created") && scans[0].contains("maxResults=100"));
        assert!(scans[1].contains("startAt=1"));
    }

    #[test]
    fn a_marker_names_one_delivery() {
        let marker = delivery_marker(&event()).unwrap();
        assert_eq!(marker, delivery_marker(&event()).unwrap());
        assert!(marker.starts_with(MARKER_PREFIX));
        assert!(marker
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'));

        let change = |edit: fn(&mut GitHubIssueEvent)| {
            let mut event = event();
            edit(&mut event);
            delivery_marker(&event).unwrap()
        };
        for other in [
            change(|event| event.action = "edited".to_string()),
            change(|event| event.issue.updated_at = Some("2026-05-05T00:00:00Z".to_string())),
            change(|event| event.issue.title.push('!')),
            change(|event| event.issue.body = None),
            change(|event| event.issue.id += 1),
            change(|event| event.repository.id += 1),
        ] {
            assert_ne!(other, marker);
        }
    }

    #[tokio::test]
    async fn a_long_event_cannot_push_the_marker_out_of_the_comment() {
        let rule = rule("    on_existing: comment\n");
        let mut event = event();
        event.issue.title = "x".repeat(200_000);
        let mock = jira_with(&[issue(7, &[&canonical()], "new")]).await;

        // The title feeds the older label as well, and the canonical one holds.
        run(&mock, &rule, &event).await.unwrap();

        let body = writes(&mock).await[0].body_text();
        assert!(body.contains(&delivery_marker(&event).unwrap()));
        assert!(body.len() < 4_000, "{} bytes", body.len());
    }

    #[tokio::test]
    async fn update_and_comment_does_both_and_noop_only_looks() {
        let mock = jira_with(&[issue(7, &[&canonical()], "new")]).await;
        let outcome = run(
            &mock,
            &rule("    on_existing: update_and_comment\n"),
            &event(),
        )
        .await
        .unwrap();
        assert!(outcome.updated);
        assert_eq!(
            sent(&writes(&mock).await),
            [
                ("PUT".to_string(), path_of("KAN-7")),
                ("POST".to_string(), comments_of("KAN-7")),
            ]
        );

        let mock = jira_with(&[
            issue(7, &[&canonical()], "new"),
            issue(8, &[&canonical()], "new"),
        ])
        .await;
        let outcome = run(&mock, &rule(""), &event()).await.unwrap();
        assert!(outcome.deduped && !outcome.updated);
        assert_eq!(mock.journal().await.len(), 1, "one search and nothing else");
    }

    #[tokio::test]
    async fn a_resolved_issue_is_written_to_only_under_reconcile() {
        let policies = "    on_existing: update_and_comment\n    migration:\n      adopt: true\n";
        for (extra, expected_writes) in [
            ("", 0),
            ("    update:\n      when_resolved: reconcile\n", 2),
        ] {
            let rule = rule(&format!("{policies}{extra}"));
            let mock = jira_with(&[issue(7, &[&canonical()], "done")]).await;
            let outcome = run(&mock, &rule, &event()).await.unwrap();
            assert!(outcome.deduped);
            assert_eq!(outcome.updated, expected_writes > 0, "{extra}");
            assert_eq!(writes(&mock).await.len(), expected_writes, "{extra}");
        }

        // The status comes from the issue, not from the index, which can lag.
        let rule = rule("    on_existing: update\n");
        let mock = JiraMock::start().await;
        mock.stub(
            "POST",
            SEARCH,
            Step::json(
                200,
                &json!({"issues": [issue(7, &[&canonical()], "new")], "isLast": true}),
            ),
        )
        .await;
        mock.stub(
            "GET",
            &path_of("KAN-7"),
            Step::json(200, &issue(7, &[&canonical()], "done")),
        )
        .await;
        assert!(!run(&mock, &rule, &event()).await.unwrap().updated);
    }

    #[tokio::test]
    async fn adopt_swaps_the_old_label_for_the_canonical_one_and_changes_nothing_else() {
        let rule = rule("    migration:\n      adopt: true\n");
        let old = legacy(&rule);
        let mock = jira_with(&[issue(7, &[&old, "triaged"], "new")]).await;

        assert!(run(&mock, &rule, &event()).await.unwrap().updated);
        let writes_made = writes(&mock).await;
        assert_eq!(sent(&writes_made), [("PUT".to_string(), path_of("KAN-7"))]);
        assert_eq!(
            writes_made[0].body_json().unwrap(),
            json!({"update": {"labels": [{"add": canonical()}, {"remove": old}]}})
        );

        // One that somebody gave both labels loses the older one.
        let mock = jira_with(&[issue(7, &[&old, &canonical()], "new")]).await;
        run(&mock, &rule, &event()).await.unwrap();
        assert_eq!(
            writes(&mock).await[0].body_json().unwrap(),
            json!({"update": {"labels": [{"remove": old}]}})
        );

        // An issue that is on the canonical label already needs nothing.
        let mock = jira_with(&[issue(7, &[&canonical()], "new")]).await;
        assert!(!run(&mock, &rule, &event()).await.unwrap().updated);
        assert!(writes(&mock).await.is_empty());
    }

    #[tokio::test]
    async fn an_update_without_adopt_leaves_the_old_label_in_place() {
        let rule = rule("    on_existing: update\n");
        let old = legacy(&rule);
        let mock = jira_with(&[issue(7, &[&old, "dependabot", "security"], "new")]).await;

        run(&mock, &rule, &event()).await.unwrap();

        assert_eq!(
            writes(&mock).await[0].body_json().unwrap().get("update"),
            None
        );
    }

    #[tokio::test]
    async fn the_summary_fallback_finds_and_adopts_an_issue_no_scheme_labelled() {
        let rule = rule("    migration:\n      adopt: true\n      summary_fallback: true\n");
        let mut unlabelled = issue(7, &["triaged"], "new");
        unlabelled["fields"]["summary"] = json!(summary(&rule));
        let mock = jira_with(&[unlabelled.clone()]).await;

        let outcome = run(&mock, &rule, &event()).await.unwrap();
        assert!(outcome.deduped && outcome.updated);
        assert_eq!(
            writes(&mock).await[0].body_json().unwrap(),
            json!({"update": {"labels": [{"add": canonical()}]}})
        );
        let search = &mock.journal().await[0];
        assert!(search.body_json().unwrap()["jql"]
            .as_str()
            .unwrap()
            .contains("OR summary ~"));

        // The same summary on an issue that belongs to another GitHub issue is not
        // this delivery's: under either scheme, under another rule's prefix, and
        // as a duplicate that lost its identity label.
        for taken in [
            format!("{PREFIX}-gh-598178766-2"),
            format!("{PREFIX}-0123456789ab"),
            "another-team-gh-555-2".to_string(),
            format!("{PREFIX}-gh-598178766-2-duplicate"),
            format!("{PREFIX}-0123456789ab-duplicate"),
        ] {
            let mut other = unlabelled.clone();
            other["fields"]["labels"] = json!([taken]);
            let mock = jira_with(&[other]).await;
            let outcome = run(&mock, &rule, &event()).await.unwrap();
            assert!(outcome.created, "{taken}");
            assert_eq!(
                sent(&writes(&mock).await),
                [("POST".to_string(), CREATE.to_string())],
                "{taken}"
            );
        }
    }

    #[tokio::test]
    async fn an_older_label_does_not_claim_what_another_github_issue_already_took_over() {
        // Two GitHub issues with one title shared this label. The other one adopted
        // the issue, and somebody put the old label back.
        let rule = rule("    on_existing: update\n    migration:\n      adopt: true\n");
        let old = legacy(&rule);
        let mock = jira_with(&[issue(
            7,
            &[&old, &format!("{PREFIX}-gh-598178766-2")],
            "new",
        )])
        .await;

        assert!(run(&mock, &rule, &event()).await.unwrap().created);
        assert_eq!(
            sent(&writes(&mock).await),
            [("POST".to_string(), CREATE.to_string())]
        );
    }

    #[tokio::test]
    async fn a_search_result_the_issue_contradicts_stops_the_run_before_any_write() {
        let rule = rule("    on_existing: update_and_comment\n");
        for answer in [
            Step::json(200, &issue(7, &["triaged"], "new")),
            Step::status(404),
        ] {
            let mock = JiraMock::start().await;
            mock.stub(
                "POST",
                SEARCH,
                Step::json(
                    200,
                    &json!({"issues": [issue(7, &[&canonical()], "new")], "isLast": true}),
                ),
            )
            .await;
            mock.stub("GET", &path_of("KAN-7"), answer).await;

            let error = format!("{:#}", run(&mock, &rule, &event()).await.unwrap_err());

            assert!(
                error.contains("KAN-7")
                    && (error.contains("Nothing was changed") || error.contains("was not changed")),
                "{error}"
            );
            assert!(writes(&mock).await.is_empty());
        }
    }

    #[tokio::test]
    async fn an_issue_that_lost_its_label_is_not_written_to_because_of_its_summary() {
        let rule = rule(
            "    on_existing: update\n    migration:\n      summary_fallback: true\n      adopt: true\n",
        );
        let searched = [
            issue(7, &[&canonical()], "new"),
            issue(8, &[&canonical()], "new"),
        ];
        // KAN-8 owns the label. KAN-7 lost it after Jira built its index, and
        // still has the very summary the fallback looks for.
        let mut stale = issue(7, &[], "new");
        stale["fields"]["summary"] = json!(summary(&rule));
        let held = [stale, searched[1].clone()];
        let mock = jira_that_answers(vec![hits(&searched)], Step::status(500), &held).await;

        let error = format!("{:#}", run(&mock, &rule, &event()).await.unwrap_err());

        assert!(
            error.contains("KAN-7") && error.contains("Nothing was changed"),
            "{error}"
        );
        assert!(writes(&mock).await.is_empty());
    }

    #[tokio::test]
    async fn an_issue_that_gained_the_label_outranks_what_the_search_put_first() {
        let rule = rule(
            "    on_existing: update\n    update:\n      when_resolved: reconcile\n    migration:\n      summary_fallback: true\n      adopt: true\n",
        );
        let titled = |id: u64, labels: &[&str], status: &str| {
            let mut issue = issue(id, labels, status);
            issue["fields"]["summary"] = json!(summary(&rule));
            issue
        };
        let (canonical, old) = (canonical(), legacy(&rule));

        // What the search still says about KAN-7 and KAN-8, what they hold, and
        // the one issue that may be written to.
        for (name, searched, held, status, target) in [
            ("adopted", [None, None], [None, Some(&canonical)], "done", 8),
            ("adopted", [None, None], [None, Some(&canonical)], "new", 8),
            (
                "adopted past an old label",
                [Some(&old), None],
                [Some(&old), Some(&canonical)],
                "new",
                8,
            ),
            ("old label", [None, None], [None, Some(&old)], "new", 8),
            ("control", [None, None], [None, None], "done", 8),
            ("control", [None, None], [None, None], "new", 7),
        ] {
            let issues = |labels: [Option<&String>; 2]| {
                let labels =
                    labels.map(|label| label.map_or_else(Vec::new, |label| vec![label.as_str()]));
                [titled(7, &labels[0], status), titled(8, &labels[1], "new")]
            };
            let mock = jira_that_answers(
                vec![hits(&issues(searched))],
                Step::status(500),
                &issues(held),
            )
            .await;

            let outcome = run(&mock, &rule, &event()).await.unwrap();

            let context = format!("{name}, KAN-7 {status}");
            let key = format!("KAN-{target}");
            assert_eq!(outcome.jira_issue_key.as_deref(), Some(&*key), "{context}");
            let writes = writes(&mock).await;
            assert_eq!(
                sent(&writes),
                [("PUT".to_string(), path_of(&key))],
                "{context}"
            );
            // The label ends up on one issue: it is added only where nobody has it.
            let adds = writes[0].body_json().unwrap()["update"]["labels"]
                .to_string()
                .contains(&canonical);
            assert_eq!(adds, held[1] != Some(&canonical), "{context}");
        }
    }

    #[tokio::test]
    async fn the_lowest_id_keeps_the_label_whatever_the_search_said_about_it() {
        let rule = rule(
            "    on_existing: update\n    update:\n      when_resolved: reconcile\n    migration:\n      summary_fallback: true\n      adopt: true\n",
        );
        let canonical = canonical();
        let titled = |id: u64, labels: &[&str], status: &str| {
            let mut issue = issue(id, labels, status);
            issue["fields"]["summary"] = json!(summary(&rule));
            issue
        };
        // The search knows the label on KAN-8 only, so it ranks KAN-8 first.
        let searched = [titled(7, &[], "new"), titled(8, &[&canonical], "new")];

        for (status, key, written) in [
            // KAN-7 gets the delivery, and KAN-8 only the duplicate label.
            ("new", "KAN-7", vec!["KAN-7", "KAN-8"]),
            // A closed KAN-7 is passed over, and keeps its label all the same.
            ("done", "KAN-8", vec!["KAN-8"]),
        ] {
            let held = [
                titled(7, &[&canonical], status),
                titled(8, &[&canonical], "new"),
            ];
            let mock = jira_that_answers(vec![hits(&searched)], Step::status(500), &held).await;

            let outcome = run(&mock, &rule, &event()).await.unwrap();

            assert_eq!(outcome.jira_issue_key.as_deref(), Some(key), "{status}");
            let writes = writes(&mock).await;
            let expected: Vec<_> = written
                .iter()
                .map(|key| ("PUT".to_string(), path_of(key)))
                .collect();
            assert_eq!(sent(&writes), expected, "{status}");
            assert!(writes[0].body_json().unwrap()["fields"]["summary"].is_string());
            if let Some(cleanup) = writes.get(1) {
                let body = cleanup.body_json().unwrap();
                assert!(body.get("fields").is_none() && body.get("properties").is_none());
                assert_eq!(
                    body["update"]["labels"],
                    json!([{"add": duplicate_label(&canonical)}, {"remove": canonical}])
                );
            }
        }
    }

    #[tokio::test]
    async fn a_copy_that_holds_a_newer_event_is_neither_overwritten_nor_hidden() {
        // A create-only run and an updating one each created an issue, so only
        // KAN-8 says which event it shows.
        let held = [
            issue(7, &[&canonical()], "new"),
            issue(8, &[&canonical()], "new"),
        ];
        let (update, comment) = (
            rule("    on_existing: update\n"),
            rule("    on_existing: comment\n"),
        );
        let on = |method: &str, path: String| (method.to_string(), path);
        let edited = |key: &str| on("PUT", path_of(key));
        let noted = || on("POST", comments_of("KAN-7"));

        for (name, rule, stored, expected) in [
            ("older event", &update, "2026-05-04T12:41:08Z", vec![]),
            (
                "same event",
                &update,
                "2026-05-04T12:41:07Z",
                vec![edited("KAN-7"), edited("KAN-8")],
            ),
            (
                "newer event",
                &update,
                "2026-05-04T12:41:06Z",
                vec![edited("KAN-7"), edited("KAN-8")],
            ),
            (
                "a rule that writes no fields",
                &comment,
                "2026-05-04T12:41:06Z",
                vec![noted()],
            ),
        ] {
            let mock = jira_with(&held).await;
            mock.stub(
                "GET",
                &property_of("KAN-8"),
                Step::json(
                    200,
                    &json!({
                        "key": SOURCE_PROPERTY,
                        "value": {"issueId": 2_147_000_001_u64, "updatedAt": stored},
                    }),
                ),
            )
            .await;

            let outcome = run(&mock, rule, &event()).await.unwrap();

            assert_eq!(outcome.jira_issue_key.as_deref(), Some("KAN-7"), "{name}");
            assert_eq!(outcome.updated, !expected.is_empty(), "{name}");
            assert_eq!(sent(&writes(&mock).await), expected, "{name}");
        }
    }

    #[tokio::test]
    async fn an_answer_that_leaves_something_out_changes_nothing() {
        let skip = rule("    on_existing: comment\n");
        let adopt = rule("    migration:\n      adopt: true\n      summary_fallback: true\n");
        let copies = [
            issue(9, &[&canonical()], "done"),
            issue(10, &[&canonical()], "new"),
        ];
        let mut unlabelled = issue(9, &[], "new");
        unlabelled["fields"]["summary"] = json!(summary(&adopt));
        let only = [unlabelled];

        for (rule, found, expected) in [
            (
                &skip,
                &copies[..],
                ("POST".to_string(), comments_of("KAN-10")),
            ),
            (&adopt, &only[..], ("PUT".to_string(), path_of("KAN-9"))),
        ] {
            let mock = jira_with(found).await;
            run(&mock, rule, &event()).await.unwrap();
            assert_eq!(sent(&writes(&mock).await), [expected]);

            // The search is as before. Only the fresh read of KAN-9 is short.
            for path in [
                &["fields", "labels"][..],
                &["fields", "summary"],
                &["fields", "status"],
                &["fields", "status", "statusCategory"],
                &["fields", "status", "statusCategory", "key"],
            ] {
                let mut fresh = found.to_vec();
                let (last, parents) = path.split_last().unwrap();
                let parent = parents.iter().fold(&mut fresh[0], |at, key| &mut at[*key]);
                parent.as_object_mut().unwrap().remove(*last).unwrap();
                let mock = jira_that_answers(vec![hits(found)], Step::status(500), &fresh).await;

                let error = run(&mock, rule, &event()).await.unwrap_err();

                assert!(format!("{error:#}").contains("without its summary, labels or status"));
                assert!(writes(&mock).await.is_empty(), "{path:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_past_event_or_comment_that_cannot_be_read_stops_the_write_it_guards() {
        let (update, comment) = (
            rule("    on_existing: update\n"),
            rule("    on_existing: comment\n"),
        );
        let found = [issue(7, &[&canonical()], "new")];
        let other = json!({"id": "2", "body": "somebody else's"});
        for (rule, route, answers) in [
            (
                &update,
                property_of("KAN-7"),
                vec![json!({"key": SOURCE_PROPERTY})],
            ),
            (
                &comment,
                comments_of("KAN-7"),
                vec![json!({"comments": [{"id": "1"}], "startAt": 0, "total": 1})],
            ),
            (
                &comment,
                comments_of("KAN-7"),
                vec![json!({"comments": []})],
            ),
            // The comment of this delivery would be on the page without a list.
            (
                &comment,
                comments_of("KAN-7"),
                vec![
                    json!({"comments": [other], "startAt": 0, "total": 2}),
                    json!({"startAt": 1, "total": 2}),
                ],
            ),
        ] {
            let mock = JiraMock::start().await;
            mock.stub("POST", SEARCH, hits(&found)).await;
            mock.stub("GET", &path_of("KAN-7"), Step::json(200, &found[0]))
                .await;
            let steps = answers.iter().map(|answer| Step::json(200, answer));
            mock.script("GET", &route, steps.collect()).await;
            mock.stub("PUT", &path_of("KAN-7"), Step::status(204)).await;
            mock.stub(
                "POST",
                &comments_of("KAN-7"),
                Step::json(201, &json!({"id": "3"})),
            )
            .await;

            let error = run(&mock, rule, &event()).await.unwrap_err();

            assert!(format!("{error:#}").starts_with("Jira "), "{error:#}");
            assert!(writes(&mock).await.is_empty(), "{answers:?}");
        }

        // A count that includes comments this account cannot see is no reason.
        let mock = JiraMock::start().await;
        mock.stub("POST", SEARCH, hits(&found)).await;
        mock.stub("GET", &path_of("KAN-7"), Step::json(200, &found[0]))
            .await;
        mock.stub(
            "GET",
            &comments_of("KAN-7"),
            Step::json(200, &json!({"comments": [], "startAt": 0, "total": 1})),
        )
        .await;
        mock.stub(
            "POST",
            &comments_of("KAN-7"),
            Step::json(201, &json!({"id": "2"})),
        )
        .await;
        assert!(run(&mock, &comment, &event()).await.unwrap().updated);
    }

    #[tokio::test]
    async fn a_copy_is_left_alone_when_the_last_read_of_it_is_short() {
        let rule = rule("    on_existing: comment\n");
        let copies = [
            issue(9, &[&canonical()], "new"),
            issue(10, &[&canonical()], "new"),
        ];
        let mut short = copies[1].clone();
        short["fields"]["status"] = json!({"name": "any"});

        let mock = JiraMock::start().await;
        mock.stub("POST", SEARCH, hits(&copies)).await;
        mock.stub("GET", &path_of("KAN-9"), Step::json(200, &copies[0]))
            .await;
        mock.script(
            "GET",
            &path_of("KAN-10"),
            vec![Step::json(200, &copies[1]), Step::json(200, &short)],
        )
        .await;
        for key in ["KAN-9", "KAN-10"] {
            mock.stub(
                "GET",
                &comments_of(key),
                Step::json(200, &json!({"comments": [], "total": 0})),
            )
            .await;
        }
        mock.stub(
            "POST",
            &comments_of("KAN-9"),
            Step::json(201, &json!({"id": "1"})),
        )
        .await;

        assert!(run(&mock, &rule, &event()).await.unwrap().updated);
        assert_eq!(
            sent(&writes(&mock).await),
            [("POST".to_string(), comments_of("KAN-9"))]
        );
    }

    #[tokio::test]
    async fn a_failed_read_of_past_events_stops_only_what_depends_on_it() {
        let comment = rule("    on_existing: comment\n");
        let update = rule("    on_existing: update_and_comment\n");
        let on = |key: &str| vec![("POST".to_string(), comments_of(key))];
        for (name, rule, statuses, refused, reads, expected) in [
            // Only the clean-up needs them here. The copy keeps its label.
            ("comment", &comment, ["new", "new"], "KAN-8", 1, on("KAN-7")),
            // The higher id cannot demote the other, so nothing needs them.
            (
                "no clean-up",
                &comment,
                ["done", "new"],
                "KAN-7",
                0,
                on("KAN-8"),
            ),
            // Here the fields could be older than what Jira shows.
            ("update", &update, ["new", "new"], "KAN-8", 1, vec![]),
        ] {
            let mock = jira_with(&[
                issue(7, &[&canonical()], statuses[0]),
                issue(8, &[&canonical()], statuses[1]),
            ])
            .await;
            mock.stub("GET", &property_of(refused), Step::status(403))
                .await;

            let outcome = run(&mock, rule, &event()).await;

            assert_eq!(outcome.is_ok(), !expected.is_empty(), "{name}");
            assert_eq!(sent(&writes(&mock).await), expected, "{name}");
            mock.assert_call_count("GET", &property_of(refused), reads)
                .await;
        }
    }

    #[tokio::test]
    async fn a_copy_keeps_stopping_older_events_when_the_first_shows_another_github_issue() {
        // `identity: fields` lets two GitHub issues share a label. KAN-7 was last
        // written from one of them, KAN-8 from a later event of ours.
        let mut rule = rule("    on_existing: update\n");
        rule.jira.dedupe.identity = "fields".to_string();
        let shared = legacy(&rule);
        let mock = jira_with(&[issue(7, &[&shared], "new"), issue(8, &[&shared], "new")]).await;
        for (key, issue_id, updated_at) in [
            ("KAN-7", 5, "2026-05-04T12:41:06Z"),
            ("KAN-8", 2_147_000_001_u64, "2026-05-04T12:41:08Z"),
        ] {
            let value = json!({"issueId": issue_id, "updatedAt": updated_at});
            mock.stub(
                "GET",
                &property_of(key),
                Step::json(200, &json!({"key": SOURCE_PROPERTY, "value": value})),
            )
            .await;
        }

        // The labels are as the first run left them, so the second sees the same.
        for _ in 0..2 {
            let outcome = run(&mock, &rule, &event()).await.unwrap();
            assert_eq!(outcome.jira_issue_key.as_deref(), Some("KAN-7"));
            assert!(!outcome.updated);
            assert!(writes(&mock).await.is_empty());
        }

        let mut newer = event();
        newer.issue.updated_at = Some("2026-05-04T12:41:09Z".to_string());
        assert!(run(&mock, &rule, &newer).await.unwrap().updated);
        assert_eq!(
            sent(&writes(&mock).await),
            ["KAN-7", "KAN-8"].map(|key| ("PUT".to_string(), path_of(key))),
            "the first issue catches up before the copy gives up its label"
        );
    }

    #[tokio::test]
    async fn an_older_event_stays_out_of_a_reopened_issue_when_another_shows_a_newer_one() {
        // No adoption, so both issues keep the label of an older release.
        let rule = rule("    on_existing: update\n");
        let old = legacy(&rule);
        let mut newer = event();
        newer.issue.updated_at = Some("2026-05-04T12:41:08Z".to_string());

        let mock = jira_with(&[issue(7, &[&old], "done"), issue(8, &[&old], "new")]).await;
        run(&mock, &rule, &newer).await.unwrap();
        let first = writes(&mock).await;
        assert_eq!(sent(&first), [("PUT".to_string(), path_of("KAN-8"))]);
        let stored = first[0].body_json().unwrap()["properties"][0].clone();

        // Somebody reopens KAN-7, which now comes first and says nothing about
        // the event it shows.
        for (event, expected) in [
            (event(), vec![]),
            (newer, vec![("PUT".to_string(), path_of("KAN-7"))]),
        ] {
            let mock = jira_with(&[issue(7, &[&old], "new"), issue(8, &[&old], "new")]).await;
            mock.stub("GET", &property_of("KAN-8"), Step::json(200, &stored))
                .await;
            let outcome = run(&mock, &rule, &event).await.unwrap();
            assert_eq!(outcome.jira_issue_key.as_deref(), Some("KAN-7"));
            assert_eq!(sent(&writes(&mock).await), expected);
        }
    }

    #[tokio::test]
    async fn what_an_issue_says_about_past_events_outlives_its_label() {
        let (update, comment) = (
            rule("    on_existing: update\n"),
            rule("    on_existing: comment\n"),
        );
        let first = issue(7, &[&canonical()], "new");
        let found = [first.clone(), issue(8, &[&canonical()], "new")];
        let marker = delivery_marker(&event()).unwrap();
        let noted =
            json!([{"id": "1", "body": threatflux_atlassian_sdk::adf::text_to_adf(&marker)}]);

        // The search still shows KAN-8 with the canonical label. It has an older
        // one by now, or none the rule knows.
        for label in [legacy(&update), "triaged".to_string()] {
            let fresh = issue(8, &[&label], "new");
            for rule in [&update, &comment] {
                let mock = JiraMock::start().await;
                mock.stub("POST", SEARCH, hits(&found)).await;
                mock.stub("GET", &path_of("KAN-7"), Step::json(200, &first))
                    .await;
                mock.stub("GET", &path_of("KAN-8"), Step::json(200, &fresh))
                    .await;
                mock.stub(
                    "GET",
                    &property_of("KAN-8"),
                    Step::json(
                        200,
                        &json!({
                            "key": SOURCE_PROPERTY,
                            "value": {
                                "issueId": 2_147_000_001_u64,
                                "updatedAt": "2026-05-04T12:41:08Z",
                            },
                        }),
                    ),
                )
                .await;
                for (key, comments) in [("KAN-7", &json!([])), ("KAN-8", &noted)] {
                    let page = json!({"comments": comments, "startAt": 0, "total": 1});
                    mock.stub("GET", &comments_of(key), Step::json(200, &page))
                        .await;
                }

                let outcome = run(&mock, rule, &event()).await.unwrap();

                let context = format!("{label} {}", rule.on_existing);
                assert_eq!(
                    outcome.jira_issue_key.as_deref(),
                    Some("KAN-7"),
                    "{context}"
                );
                assert!(!outcome.updated, "{context}");
                assert!(writes(&mock).await.is_empty(), "{context}");
            }
        }
    }

    #[tokio::test]
    async fn an_issue_on_an_older_label_neither_loses_it_nor_holds_up_the_copies() {
        let rule = rule("    on_existing: update\n");
        let mock = jira_with(&[
            issue(7, &[&legacy(&rule)], "new"),
            issue(9, &[&canonical()], "new"),
            issue(10, &[&canonical()], "new"),
        ])
        .await;
        run(&mock, &rule, &event()).await.unwrap();
        assert_eq!(
            sent(&writes(&mock).await),
            ["KAN-9", "KAN-10"].map(|key| ("PUT".to_string(), path_of(key)))
        );
    }

    #[tokio::test]
    async fn a_delivery_is_not_recorded_again_when_another_copy_comes_first() {
        let rule = rule("    on_existing: comment\n");
        for label in [canonical(), legacy(&rule)] {
            let held = |statuses: [&str; 2]| {
                [
                    issue(9, &[&label], statuses[0]),
                    issue(10, &[&label], statuses[1]),
                ]
            };
            let mock = jira_with(&held(["done", "new"])).await;
            run(&mock, &rule, &event()).await.unwrap();
            let first = writes(&mock).await;
            assert_eq!(sent(&first), [("POST".to_string(), comments_of("KAN-10"))]);

            // Somebody reopens the one and closes the other before the re-run.
            let mock = JiraMock::start().await;
            let held = held(["new", "done"]);
            mock.stub("POST", SEARCH, hits(&held)).await;
            let noted = json!({"id": "1", "body": first[0].body_json().unwrap()["body"]});
            for (issue, comments) in held.iter().zip([json!([]), json!([noted])]) {
                let key = issue["key"].as_str().unwrap();
                mock.stub("GET", &path_of(key), Step::json(200, issue))
                    .await;
                mock.stub(
                    "GET",
                    &comments_of(key),
                    Step::json(
                        200,
                        &json!({
                            "comments": comments,
                            "startAt": 0,
                            "total": comments.as_array().unwrap().len(),
                        }),
                    ),
                )
                .await;
            }
            let outcome = run(&mock, &rule, &event()).await.unwrap();
            assert_eq!(outcome.jira_issue_key.as_deref(), Some("KAN-9"));
            assert!(!outcome.updated);
            assert!(writes(&mock).await.is_empty());
        }
    }

    #[tokio::test]
    async fn a_refused_update_fails_the_run_before_the_comment() {
        let rule = rule("    on_existing: update_and_comment\n");
        let mock = JiraMock::start().await;
        let found = issue(7, &[&canonical()], "new");
        mock.stub(
            "POST",
            SEARCH,
            Step::json(200, &json!({"issues": [found], "isLast": true})),
        )
        .await;
        mock.stub("GET", &path_of("KAN-7"), Step::json(200, &found))
            .await;
        mock.stub("PUT", &path_of("KAN-7"), Step::status(400)).await;

        let error = format!("{:#}", run(&mock, &rule, &event()).await.unwrap_err());

        assert!(
            error.contains("Could not update the existing Jira issue"),
            "{error}"
        );
        mock.assert_call_count("PUT", &path_of("KAN-7"), 1).await;
        mock.assert_call_count("POST", &comments_of("KAN-7"), 0)
            .await;
    }

    #[tokio::test]
    async fn the_lowest_id_keeps_the_label_and_every_other_copy_is_linked_to_it() {
        let rule = rule("    on_existing: comment\n");
        // 9 sorts after 10 as text, and the election is on numbers.
        let mock = jira_with(&[
            issue(10, &[&canonical()], "new"),
            issue(9, &[&canonical()], "new"),
            issue(11, &[&legacy(&rule)], "new"),
        ])
        .await;

        let outcome = run(&mock, &rule, &event()).await.unwrap();

        assert_eq!(outcome.jira_issue_key.as_deref(), Some("KAN-9"));
        let writes = writes(&mock).await;
        assert_eq!(
            sent(&writes),
            [
                ("POST".to_string(), comments_of("KAN-9")),
                ("PUT".to_string(), path_of("KAN-10")),
            ],
            "an issue on another label is no duplicate, and none is closed or deleted"
        );
        assert_eq!(
            writes[1].body_json().unwrap(),
            json!({"update": {
                "labels": [
                    {"add": format!("{}-duplicate", canonical())},
                    {"remove": canonical()},
                ],
                "issuelinks": [{"add": {
                    "type": {"name": "Duplicate"},
                    "outwardIssue": {"key": "KAN-9"},
                }}],
            }})
        );
    }

    #[tokio::test]
    async fn an_open_copy_is_preferred_and_a_resolved_one_keeps_its_label() {
        let skip = rule("    on_existing: comment\n");
        let reconcile =
            rule("    on_existing: comment\n    update:\n      when_resolved: reconcile\n");
        let on = |id: u64| ("POST".to_string(), comments_of(&format!("KAN-{id}")));
        let demoted = |id: u64| ("PUT".to_string(), path_of(&format!("KAN-{id}")));

        for (rule, statuses, key, expected) in [
            // Somebody closed the older copy and works in the newer one.
            (&skip, ["done", "new"], "KAN-10", vec![on(10)]),
            (&reconcile, ["done", "new"], "KAN-10", vec![on(10)]),
            // The newer one is closed already, and `skip` means no write at all.
            (&skip, ["new", "done"], "KAN-9", vec![on(9)]),
            (
                &reconcile,
                ["new", "done"],
                "KAN-9",
                vec![on(9), demoted(10)],
            ),
            (&skip, ["done", "done"], "KAN-9", vec![]),
            (
                &reconcile,
                ["done", "done"],
                "KAN-9",
                vec![on(9), demoted(10)],
            ),
        ] {
            let mock = jira_with(&[
                issue(9, &[&canonical()], statuses[0]),
                issue(10, &[&canonical()], statuses[1]),
            ])
            .await;
            let outcome = run(&mock, rule, &event()).await.unwrap();
            let context = format!("{statuses:?} {}", rule.update.when_resolved);
            assert_eq!(outcome.jira_issue_key.as_deref(), Some(key), "{context}");
            assert_eq!(outcome.updated, !expected.is_empty(), "{context}");
            assert_eq!(sent(&writes(&mock).await), expected, "{context}");
        }
    }

    #[tokio::test]
    async fn a_duplicate_that_cannot_be_demoted_does_not_fail_the_delivery() {
        let rule = rule("    on_existing: comment\n");
        let copies = [
            issue(9, &[&canonical()], "new"),
            issue(10, &[&canonical()], "new"),
            issue(11, &[&canonical()], "new"),
        ];
        let mock = JiraMock::start().await;
        mock.stub(
            "POST",
            SEARCH,
            Step::json(200, &json!({"issues": copies, "isLast": true})),
        )
        .await;
        mock.stub("GET", &path_of("KAN-9"), Step::json(200, &copies[0]))
            .await;
        for key in ["KAN-9", "KAN-10", "KAN-11"] {
            mock.stub(
                "GET",
                &comments_of(key),
                Step::json(200, &json!({"comments": [], "total": 0})),
            )
            .await;
        }
        mock.stub(
            "POST",
            &comments_of("KAN-9"),
            Step::json(201, &json!({"id": "1"})),
        )
        .await;
        // A site without the link type refuses the edit as a whole.
        mock.stub("GET", &path_of("KAN-10"), Step::json(200, &copies[1]))
            .await;
        mock.stub("PUT", &path_of("KAN-10"), Step::status(400))
            .await;
        // Another run demoted this one already, and the index is behind.
        mock.stub(
            "GET",
            &path_of("KAN-11"),
            Step::json(200, &issue(11, &[], "new")),
        )
        .await;

        assert!(run(&mock, &rule, &event()).await.unwrap().updated);

        mock.assert_call_count("PUT", &path_of("KAN-10"), 1).await;
        mock.assert_call_count("PUT", &path_of("KAN-11"), 0).await;
    }
}
