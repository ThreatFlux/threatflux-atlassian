//! What people attach to an issue: comments, worklogs, links, files and votes.

use std::collections::BTreeMap;

use reqwest::{multipart, Method};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{JiraV3, V3AddCommentRequest, V3Comment, V3IssueRef, V3User, V3Visibility};
use crate::adf::RichText;
use crate::client::{Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};
use crate::rest::{
    id_as_text, next_offset, null_as_default, set_rich_text, starts_too_early, Page,
};

/// Who watches an issue.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Watchers {
    /// How many people watch it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_count: Option<u64>,
    /// Whether the caller does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_watching: Option<bool>,
    /// The watchers. Empty unless the caller may see them.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub watchers: Vec<V3User>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Who voted for an issue.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Votes {
    /// How many votes it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub votes: Option<u64>,
    /// Whether the caller voted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_voted: Option<bool>,
    /// The voters. Empty unless the caller may see them.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub voters: Vec<V3User>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Time logged on an issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Worklog {
    /// Worklog id.
    pub id: String,
    /// Issue id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_id: Option<String>,
    /// Who logged it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<V3User>,
    /// Who last changed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_author: Option<V3User>,
    /// The comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<RichText>,
    /// When the work started, ISO 8601.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<String>,
    /// When it was logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// When it was last changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    /// Time spent, such as `3h 20m`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_spent: Option<String>,
    /// Time spent, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_spent_seconds: Option<u64>,
    /// Who can see it, if not everyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<V3Visibility>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One page of an issue's worklogs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct WorklogPage {
    /// The worklogs, oldest first.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub worklogs: Vec<Worklog>,
    /// Offset of the first one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_at: Option<u64>,
    /// Page size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u64>,
    /// How many there are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl Page for WorklogPage {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        starts_too_early(self.start_at, self.worklogs.len(), sent("startAt"))
    }
}

impl WorklogPage {
    /// The offset of the next page, or `None` once every worklog was read.
    #[must_use]
    pub fn next_start_at(&self) -> Option<u64> {
        next_offset(self.start_at, self.worklogs.len(), self.total, None)
    }
}

/// A kind of issue link, such as `Blocks`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct V3LinkType {
    /// Link type id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Link type name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// How the link reads from the inward issue, such as `is blocked by`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inward: Option<String>,
    /// How it reads from the outward issue, such as `blocks`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outward: Option<String>,
    /// API URL of the link type.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The reply that wraps the list of link types.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LinkTypes {
    /// The link types.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issue_link_types: Vec<V3LinkType>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A link between two issues.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct V3IssueLink {
    /// Link id.
    pub id: String,
    /// The kind of link.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub link_type: Option<V3LinkType>,
    /// The issue on the inward side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inward_issue: Option<V3IssueRef>,
    /// The issue on the outward side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outward_issue: Option<V3IssueRef>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A link from an issue to something outside Jira.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RemoteLink {
    /// Remote link id.
    pub id: u64,
    /// API URL of the remote link.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// The id the linking system gave it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_id: Option<String>,
    /// The system the link leads to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<RemoteApplication>,
    /// How the issue relates to it, such as `causes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
    /// What the link leads to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<RemoteObject>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The system a remote link leads to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RemoteApplication {
    /// Type of the application, such as `com.acme.tracker`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub application_type: Option<String>,
    /// Name to group links by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What a remote link leads to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RemoteObject {
    /// Address.
    pub url: String,
    /// Title.
    pub title: String,
    /// One line about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Icon to show beside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<RemoteIcon>,
    /// Whether it is resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<RemoteStatus>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl RemoteObject {
    /// A link to `url` shown as `title`.
    #[must_use]
    pub fn new(url: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            title: title.into(),
            summary: None,
            icon: None,
            status: None,
            other: BTreeMap::new(),
        }
    }
}

/// An icon of a remote link.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RemoteIcon {
    /// Address of a 16 by 16 pixel image.
    #[serde(rename = "url16x16", default, skip_serializing_if = "Option::is_none")]
    pub url_16x16: Option<String>,
    /// Tooltip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Where the icon leads, for a status icon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The state of what a remote link leads to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RemoteStatus {
    /// Whether it is resolved, which strikes the link through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<bool>,
    /// Icon for the state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<RemoteIcon>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The remote link a write created or changed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreatedRemoteLink {
    /// Remote link id.
    pub id: u64,
    /// API URL of the remote link.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A file on an issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Attachment {
    /// Attachment id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// File name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    /// Content type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Who added it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<V3User>,
    /// When it was added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// Address of the content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Address of the thumbnail, for an image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<String>,
    /// API URL of the attachment.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What the site allows for attachments.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AttachmentSettings {
    /// Whether attachments are on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Largest file it takes, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_limit: Option<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Which worklogs of an issue to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorklogQuery {
    /// Only work started on or after this time, in epoch milliseconds.
    pub started_after: Option<i64>,
    /// Only work started before this time, in epoch milliseconds.
    pub started_before: Option<i64>,
    /// Offset of the first worklog.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl WorklogQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`started_after`](Self::started_after).
    #[must_use]
    pub const fn with_started_after(mut self, started_after: i64) -> Self {
        self.started_after = Some(started_after);
        self
    }

    /// Sets [`started_before`](Self::started_before).
    #[must_use]
    pub const fn with_started_before(mut self, started_before: i64) -> Self {
        self.started_before = Some(started_before);
        self
    }

    /// Sets [`start_at`](Self::start_at).
    #[must_use]
    pub const fn with_start_at(mut self, start_at: u64) -> Self {
        self.start_at = Some(start_at);
        self
    }

    /// Sets [`max_results`](Self::max_results).
    #[must_use]
    pub const fn with_max_results(mut self, max_results: u32) -> Self {
        self.max_results = Some(max_results);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.started_after {
            pairs.push(("startedAfter", value.to_string()));
        }
        if let Some(value) = self.started_before {
            pairs.push(("startedBefore", value.to_string()));
        }
        if let Some(value) = self.start_at {
            pairs.push(("startAt", value.to_string()));
        }
        if let Some(value) = self.max_results {
            pairs.push(("maxResults", value.to_string()));
        }
        pairs
    }
}

/// What a worklog change does besides changing the worklog.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorklogOptions {
    /// Whether watchers are emailed. They are by default.
    pub notify_users: Option<bool>,
    /// What happens to the remaining estimate: `auto` (the default), `leave`, `new` or
    /// `manual`.
    pub adjust_estimate: Option<String>,
    /// The new estimate, such as `2d`, for `new`.
    pub new_estimate: Option<String>,
    /// How much to take off the estimate, for `manual` when adding a worklog.
    pub reduce_by: Option<String>,
    /// How much to put back on the estimate, for `manual` when deleting one.
    pub increase_by: Option<String>,
}

impl WorklogOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`notify_users`](Self::notify_users).
    #[must_use]
    pub const fn with_notify_users(mut self, notify_users: bool) -> Self {
        self.notify_users = Some(notify_users);
        self
    }

    /// Sets [`adjust_estimate`](Self::adjust_estimate).
    #[must_use]
    pub fn with_adjust_estimate(mut self, adjust_estimate: impl Into<String>) -> Self {
        self.adjust_estimate = Some(adjust_estimate.into());
        self
    }

    /// Sets [`new_estimate`](Self::new_estimate).
    #[must_use]
    pub fn with_new_estimate(mut self, new_estimate: impl Into<String>) -> Self {
        self.new_estimate = Some(new_estimate.into());
        self
    }

    /// Sets [`reduce_by`](Self::reduce_by).
    #[must_use]
    pub fn with_reduce_by(mut self, reduce_by: impl Into<String>) -> Self {
        self.reduce_by = Some(reduce_by.into());
        self
    }

    /// Sets [`increase_by`](Self::increase_by).
    #[must_use]
    pub fn with_increase_by(mut self, increase_by: impl Into<String>) -> Self {
        self.increase_by = Some(increase_by.into());
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.notify_users {
            pairs.push(("notifyUsers", value.to_string()));
        }
        if let Some(value) = &self.adjust_estimate {
            pairs.push(("adjustEstimate", value.clone()));
        }
        if let Some(value) = &self.new_estimate {
            pairs.push(("newEstimate", value.clone()));
        }
        if let Some(value) = &self.reduce_by {
            pairs.push(("reduceBy", value.clone()));
        }
        if let Some(value) = &self.increase_by {
            pairs.push(("increaseBy", value.clone()));
        }
        pairs
    }
}

/// Time to log, or a change to a worklog.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct WorklogRequest {
    /// When the work started, as `2026-01-17T12:34:00.000+0000`. Required to log time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<String>,
    /// Time spent, such as `3h 20m`. Logging time takes this or the seconds, not both.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_spent: Option<String>,
    /// Time spent, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_spent_seconds: Option<u64>,
    /// A comment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<RichText>,
    /// Who can see it. Everyone by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<V3Visibility>,
}

impl WorklogRequest {
    /// A request that sets nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`started`](Self::started).
    #[must_use]
    pub fn with_started(mut self, started: impl Into<String>) -> Self {
        self.started = Some(started.into());
        self
    }

    /// Sets [`time_spent`](Self::time_spent).
    #[must_use]
    pub fn with_time_spent(mut self, time_spent: impl Into<String>) -> Self {
        self.time_spent = Some(time_spent.into());
        self
    }

    /// Sets [`time_spent_seconds`](Self::time_spent_seconds).
    #[must_use]
    pub const fn with_time_spent_seconds(mut self, time_spent_seconds: u64) -> Self {
        self.time_spent_seconds = Some(time_spent_seconds);
        self
    }

    /// Sets [`comment`](Self::comment).
    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<RichText>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// Sets [`visibility`](Self::visibility).
    #[must_use]
    pub fn with_visibility(mut self, visibility: V3Visibility) -> Self {
        self.visibility = Some(visibility);
        self
    }
}

/// A link to make between two issues.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LinkIssues {
    /// The kind of link, by name or id.
    #[serde(rename = "type")]
    pub link_type: V3LinkType,
    /// The issue on the inward side.
    pub inward_issue: V3IssueRef,
    /// The issue on the outward side.
    pub outward_issue: V3IssueRef,
    /// A comment to add to the outward issue.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<RichText>,
}

impl LinkIssues {
    /// Creates the request from its required members.
    #[must_use]
    pub const fn new(
        link_type: V3LinkType,
        inward_issue: V3IssueRef,
        outward_issue: V3IssueRef,
    ) -> Self {
        Self {
            link_type,
            inward_issue,
            outward_issue,
            comment: None,
        }
    }

    /// Sets [`comment`](Self::comment).
    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<RichText>) -> Self {
        self.comment = Some(comment.into());
        self
    }
}

/// A remote link to create or change.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RemoteLinkRequest {
    /// What the link leads to.
    pub object: RemoteObject,
    /// An id for the link. Jira updates the link that already has it instead of adding
    /// another.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_id: Option<String>,
    /// The system the link leads to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<RemoteApplication>,
    /// How the issue relates to it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
}

impl RemoteLinkRequest {
    /// Creates the request from its required members.
    #[must_use]
    pub const fn new(object: RemoteObject) -> Self {
        Self {
            object,
            global_id: None,
            application: None,
            relationship: None,
        }
    }

    /// Sets [`global_id`](Self::global_id).
    #[must_use]
    pub fn with_global_id(mut self, global_id: impl Into<String>) -> Self {
        self.global_id = Some(global_id.into());
        self
    }

    /// Sets [`application`](Self::application).
    #[must_use]
    pub fn with_application(mut self, application: RemoteApplication) -> Self {
        self.application = Some(application);
        self
    }

    /// Sets [`relationship`](Self::relationship).
    #[must_use]
    pub fn with_relationship(mut self, relationship: impl Into<String>) -> Self {
        self.relationship = Some(relationship.into());
        self
    }
}

impl V3LinkType {
    /// The link type with this name, such as `Blocks`.
    #[must_use]
    pub fn by_name(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            ..Self::default()
        }
    }
}

impl WorklogRequest {
    /// Refuses a request that cannot create a worklog.
    fn check_new(&self) -> Result<()> {
        if self.started.is_none() {
            return Err(AtlassianError::validation(
                "logging time needs the time the work started",
            ));
        }
        if self.time_spent.is_some() == self.time_spent_seconds.is_some() {
            return Err(AtlassianError::validation(
                "logging time takes either time_spent or time_spent_seconds",
            ));
        }
        Ok(())
    }

    /// The request body, with the comment normalized to ADF.
    fn body(&self) -> Result<Value> {
        let mut body = serde_json::to_value(self)?;
        set_rich_text(&mut body, "comment", self.comment.as_ref())?;
        Ok(body)
    }
}

impl JiraV3<'_> {
    /// Reads one comment. `GET /rest/api/3/issue/{issue}/comment/{comment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_comment(&self, issue: &str, comment_id: &str) -> Result<V3Comment> {
        let segments = ["rest", "api", "3", "issue", issue, "comment", comment_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Replaces the body of a comment. `PUT
    /// /rest/api/3/issue/{issue}/comment/{comment_id}`.
    ///
    /// Name the [`visibility`](V3AddCommentRequest::visibility) again when the comment
    /// has one, so that an edit cannot widen who sees it.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the body is empty or cannot be written, before anything is sent. Otherwise whatever the transport returns.
    pub async fn update_comment(
        &self,
        issue: &str,
        comment_id: &str,
        comment: impl Into<V3AddCommentRequest> + Send,
    ) -> Result<V3Comment> {
        let body = serde_json::to_value(comment.into().into_wire()?)?;
        let segments = ["rest", "api", "3", "issue", issue, "comment", comment_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a comment. `DELETE /rest/api/3/issue/{issue}/comment/{comment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_comment(&self, issue: &str, comment_id: &str) -> Result<()> {
        let segments = ["rest", "api", "3", "issue", issue, "comment", comment_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads who watches an issue. `GET /rest/api/3/issue/{issue}/watchers`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_watchers(&self, issue: &str) -> Result<Watchers> {
        let segments = ["rest", "api", "3", "issue", issue, "watchers"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Adds a watcher to an issue, the caller with `None`.
    /// `POST /rest/api/3/issue/{issue}/watchers`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn add_watcher(&self, issue: &str, account_id: Option<&str>) -> Result<()> {
        // The body is the account id itself, as a JSON string.
        let body = json!(account_id);
        let segments = ["rest", "api", "3", "issue", issue, "watchers"];
        let request = TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite);
        self.transport
            .apply(if account_id.is_some() {
                request.json(&body)
            } else {
                request
            })
            .await
    }

    /// Removes a watcher from an issue. `DELETE /rest/api/3/issue/{issue}/watchers`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn remove_watcher(&self, issue: &str, account_id: &str) -> Result<()> {
        let query = [("accountId", account_id)];
        let segments = ["rest", "api", "3", "issue", issue, "watchers"];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads who voted for an issue. `GET /rest/api/3/issue/{issue}/votes`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_votes(&self, issue: &str) -> Result<Votes> {
        let segments = ["rest", "api", "3", "issue", issue, "votes"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Votes for an issue as the caller. `POST /rest/api/3/issue/{issue}/votes`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn add_vote(&self, issue: &str) -> Result<()> {
        let segments = ["rest", "api", "3", "issue", issue, "votes"];
        self.transport
            .apply(TransportRequest::new(
                Method::POST,
                &segments,
                Idempotency::UnsafeWrite,
            ))
            .await
    }

    /// Takes the caller's vote back. `DELETE /rest/api/3/issue/{issue}/votes`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn remove_vote(&self, issue: &str) -> Result<()> {
        let segments = ["rest", "api", "3", "issue", issue, "votes"];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads one page of an issue's worklogs. `GET /rest/api/3/issue/{issue}/worklog`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_worklogs(&self, issue: &str, options: &WorklogQuery) -> Result<WorklogPage> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "issue", issue, "worklog"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads one worklog. `GET /rest/api/3/issue/{issue}/worklog/{worklog_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_worklog(&self, issue: &str, worklog_id: &str) -> Result<Worklog> {
        let segments = ["rest", "api", "3", "issue", issue, "worklog", worklog_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Logs time on an issue. `POST /rest/api/3/issue/{issue}/worklog`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the start is missing, if not exactly one of the time members is set, or if the comment cannot be written, before anything is sent. Otherwise whatever the transport returns.
    pub async fn add_worklog(
        &self,
        issue: &str,
        worklog: &WorklogRequest,
        options: &WorklogOptions,
    ) -> Result<Worklog> {
        let query = options.pairs();
        let body = {
            worklog.check_new()?;
            worklog.body()?
        };
        let segments = ["rest", "api", "3", "issue", issue, "worklog"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Changes a worklog. `PUT /rest/api/3/issue/{issue}/worklog/{worklog_id}`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the comment cannot be written, before anything is sent. Otherwise whatever the transport returns.
    pub async fn update_worklog(
        &self,
        issue: &str,
        worklog_id: &str,
        worklog: &WorklogRequest,
        options: &WorklogOptions,
    ) -> Result<Worklog> {
        let query = options.pairs();
        let body = worklog.body()?;
        let segments = ["rest", "api", "3", "issue", issue, "worklog", worklog_id];
        self.transport
            .store(
                TransportRequest::new(Method::PUT, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Deletes a worklog. `DELETE /rest/api/3/issue/{issue}/worklog/{worklog_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_worklog(
        &self,
        issue: &str,
        worklog_id: &str,
        options: &WorklogOptions,
    ) -> Result<()> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "issue", issue, "worklog", worklog_id];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Links two issues. `POST /rest/api/3/issueLink`.
    ///
    /// Jira answers without the id of the new link. Read either issue's `issuelinks`
    /// field to find it.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the comment cannot be written, before anything is sent. Otherwise whatever the transport returns.
    pub async fn link_issues(&self, link: &LinkIssues) -> Result<()> {
        let body = {
            let mut body = serde_json::to_value(link)?;
            if let Some(comment) = &link.comment {
                let mut wrapped = json!({});
                set_rich_text(&mut wrapped, "body", Some(comment))?;
                body["comment"] = wrapped;
            }
            body
        };
        let segments = ["rest", "api", "3", "issueLink"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads a link between two issues. `GET /rest/api/3/issueLink/{link_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_issue_link(&self, link_id: &str) -> Result<V3IssueLink> {
        let segments = ["rest", "api", "3", "issueLink", link_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Deletes a link between two issues. `DELETE /rest/api/3/issueLink/{link_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_issue_link(&self, link_id: &str) -> Result<()> {
        let segments = ["rest", "api", "3", "issueLink", link_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the kinds of link the site has. `GET /rest/api/3/issueLinkType`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_link_types(&self) -> Result<Vec<V3LinkType>> {
        let segments = ["rest", "api", "3", "issueLinkType"];
        let reply: LinkTypes = self
            .transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await?;
        Ok(reply.issue_link_types)
    }

    /// Adds a kind of link to the site. `POST /rest/api/3/issueLinkType`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_link_type(
        &self,
        name: &str,
        inward: &str,
        outward: &str,
    ) -> Result<V3LinkType> {
        let body = json!({ "name": name, "inward": inward, "outward": outward });
        let segments = ["rest", "api", "3", "issueLinkType"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Changes a kind of link. `PUT /rest/api/3/issueLinkType/{link_type_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_link_type(
        &self,
        link_type_id: &str,
        link_type: &V3LinkType,
    ) -> Result<V3LinkType> {
        let body = serde_json::to_value(link_type)?;
        let segments = ["rest", "api", "3", "issueLinkType", link_type_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a kind of link from the site. `DELETE
    /// /rest/api/3/issueLinkType/{link_type_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_link_type(&self, link_type_id: &str) -> Result<()> {
        let segments = ["rest", "api", "3", "issueLinkType", link_type_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the remote links of an issue. `GET /rest/api/3/issue/{issue}/remotelink`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_remote_links(&self, issue: &str) -> Result<Vec<RemoteLink>> {
        let segments = ["rest", "api", "3", "issue", issue, "remotelink"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Adds a remote link to an issue, or updates the one with the same
    /// [`global_id`](RemoteLinkRequest::global_id). `POST
    /// /rest/api/3/issue/{issue}/remotelink`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn set_remote_link(
        &self,
        issue: &str,
        link: &RemoteLinkRequest,
    ) -> Result<CreatedRemoteLink> {
        let body = serde_json::to_value(link)?;
        let segments = ["rest", "api", "3", "issue", issue, "remotelink"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Deletes a remote link by its id. `DELETE
    /// /rest/api/3/issue/{issue}/remotelink/{link_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_remote_link(&self, issue: &str, link_id: u64) -> Result<()> {
        let link_id = link_id.to_string();
        let segments = [
            "rest",
            "api",
            "3",
            "issue",
            issue,
            "remotelink",
            link_id.as_str(),
        ];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Deletes a remote link by the id the linking system gave it. `DELETE
    /// /rest/api/3/issue/{issue}/remotelink`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_remote_link_by_global_id(
        &self,
        issue: &str,
        global_id: &str,
    ) -> Result<()> {
        let query = [("globalId", global_id)];
        let segments = ["rest", "api", "3", "issue", issue, "remotelink"];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads whether the site takes attachments, and how large. `GET
    /// /rest/api/3/attachment/meta`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_attachment_settings(&self) -> Result<AttachmentSettings> {
        let segments = ["rest", "api", "3", "attachment", "meta"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads what is known about an attachment. `GET
    /// /rest/api/3/attachment/{attachment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_attachment(&self, attachment_id: &str) -> Result<Attachment> {
        let segments = ["rest", "api", "3", "attachment", attachment_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads the content of an attachment. `GET
    /// /rest/api/3/attachment/content/{attachment_id}`.
    ///
    /// The whole file is held in memory. Check [`Attachment::size`] first where that
    /// matters.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn download_attachment(&self, attachment_id: &str) -> Result<Vec<u8>> {
        let query = [("redirect", "false")];
        let segments = ["rest", "api", "3", "attachment", "content", attachment_id];
        self.transport
            .download(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Deletes an attachment. `DELETE /rest/api/3/attachment/{attachment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_attachment(&self, attachment_id: &str) -> Result<()> {
        let segments = ["rest", "api", "3", "attachment", attachment_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Attaches one file to an issue.
    /// `POST /rest/api/3/issue/{issue}/attachments`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn add_attachment(
        &self,
        issue: &str,
        file_name: &str,
        content: Vec<u8>,
    ) -> Result<Vec<Attachment>> {
        let part = multipart::Part::bytes(content).file_name(file_name.to_string());
        let form = multipart::Form::new().part("file", part);
        let segments = ["rest", "api", "3", "issue", issue, "attachments"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .multipart(form),
            )
            .await
    }
}
