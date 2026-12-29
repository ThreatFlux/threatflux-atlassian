//! Bulk operations, which Jira runs as background tasks, and webhooks.

use std::collections::BTreeMap;

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::issue::check_count;
use super::{JiraV3, V3User};
use crate::client::{Idempotency, TransportRequest};
use crate::error::Result;
use crate::rest::{null_as_default, repeats, OffsetPage, Page};

/// The most issues one bulk operation takes.
pub const MAX_BULK_ISSUES: usize = 1_000;

/// A bulk operation Jira accepted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BulkTask {
    /// Id to follow it by, with [`JiraV3::get_bulk_progress`].
    pub task_id: String,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How far a bulk operation is.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BulkProgress {
    /// Task id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// `ENQUEUED`, `RUNNING`, `COMPLETE`, `FAILED`, `CANCEL_REQUESTED`, `CANCELLED` or
    /// `DEAD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// How much is done, in percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_percent: Option<u64>,
    /// How many issues it covers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_issue_count: Option<u64>,
    /// Ids of the issues it changed.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub processed_accessible_issues: Vec<u64>,
    /// Why it failed on an issue, by issue id.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub failed_accessible_issues: BTreeMap<String, Vec<String>>,
    /// How many issues do not exist or are hidden from the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_or_inaccessible_issue_count: Option<u64>,
    /// Who started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_by: Option<V3User>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl BulkProgress {
    /// Whether Jira has stopped working on the task, whatever came of it.
    ///
    /// A finished task can still have failed on some issues, so read
    /// [`failed_accessible_issues`](Self::failed_accessible_issues) as well.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        matches!(
            self.status.as_deref(),
            Some("COMPLETE" | "FAILED" | "CANCELLED" | "DEAD")
        )
    }
}

/// The transitions a set of issues can go through together.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BulkTransitions {
    /// The transitions, by workflow.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub available_transitions: Vec<WorkflowTransitions>,
    /// Cursor of the page after this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starting_after: Option<String>,
    /// Cursor of the page before this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ending_before: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl Page for BulkTransitions {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        repeats(
            self.starting_after.as_deref(),
            sent("startingAfter").as_deref(),
        ) || repeats(
            self.ending_before.as_deref(),
            sent("endingBefore").as_deref(),
        )
    }
}

/// Which page of transitions to read. Set one of the two at most.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BulkTransitionQuery {
    /// The page after this cursor, from [`BulkTransitions::starting_after`].
    pub starting_after: Option<String>,
    /// The page before this cursor, from [`BulkTransitions::ending_before`].
    pub ending_before: Option<String>,
}

impl BulkTransitionQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`starting_after`](Self::starting_after).
    #[must_use]
    pub fn with_starting_after(mut self, starting_after: impl Into<String>) -> Self {
        self.starting_after = Some(starting_after.into());
        self
    }

    /// Sets [`ending_before`](Self::ending_before).
    #[must_use]
    pub fn with_ending_before(mut self, ending_before: impl Into<String>) -> Self {
        self.ending_before = Some(ending_before.into());
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.starting_after {
            pairs.push(("startingAfter", value.clone()));
        }
        if let Some(value) = &self.ending_before {
            pairs.push(("endingBefore", value.clone()));
        }
        pairs
    }
}

/// The transitions of the issues that share a workflow.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct WorkflowTransitions {
    /// The issues.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issues: Vec<String>,
    /// The transitions, each with its `transitionId`, `transitionName` and target
    /// status `to`.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub transitions: Vec<Value>,
    /// Whether some were left out because they need input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_transitions_filtered: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A webhook an app registered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Webhook {
    /// Webhook id.
    pub id: u64,
    /// The JQL an issue has to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jql_filter: Option<String>,
    /// The events it fires on.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub events: Vec<String>,
    /// Where it is delivered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Fields an update has to touch.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub field_ids_filter: Vec<String>,
    /// Issue properties a change has to touch.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issue_property_keys_filter: Vec<String>,
    /// When it expires, in epoch milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<i64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What registering webhooks did, in the order they were sent.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RegisteredWebhooks {
    /// One entry for each webhook.
    #[serde(
        rename = "webhookRegistrationResult",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub results: Vec<WebhookRegistration>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What became of one webhook.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct WebhookRegistration {
    /// Its id, if it was registered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_webhook_id: Option<u64>,
    /// Why it was not.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub errors: Vec<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// When refreshed webhooks expire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct WebhookExpiry {
    /// Epoch milliseconds.
    pub expiration_date: i64,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A webhook to register.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct WebhookDetails {
    /// The JQL an issue has to match. Jira supports a subset here: `=`, `!=`, `IN` and
    /// `NOT IN` on the common fields.
    pub jql_filter: String,
    /// The events to fire on, such as `jira:issue_created`.
    pub events: Vec<String>,
    /// Fields an update has to touch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_ids_filter: Option<Vec<String>>,
    /// Issue properties a change has to touch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue_property_keys_filter: Option<Vec<String>>,
}

impl WebhookDetails {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(
        jql_filter: impl Into<String>,
        events: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            jql_filter: jql_filter.into(),
            events: events.into_iter().map(Into::into).collect(),
            field_ids_filter: None,
            issue_property_keys_filter: None,
        }
    }

    /// Sets [`field_ids_filter`](Self::field_ids_filter).
    #[must_use]
    pub fn with_field_ids_filter(
        mut self,
        field_ids_filter: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.field_ids_filter = Some(field_ids_filter.into_iter().map(Into::into).collect());
        self
    }

    /// Sets [`issue_property_keys_filter`](Self::issue_property_keys_filter).
    #[must_use]
    pub fn with_issue_property_keys_filter(
        mut self,
        issue_property_keys_filter: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.issue_property_keys_filter = Some(
            issue_property_keys_filter
                .into_iter()
                .map(Into::into)
                .collect(),
        );
        self
    }
}

/// The body of a bulk operation on a plain list of issues.
fn selection(issues: &[&str]) -> Result<Value> {
    check_count("issues", issues.len(), MAX_BULK_ISSUES)?;
    Ok(json!({ "selectedIssueIdsOrKeys": issues }))
}

/// [`selection`], with whether watchers are emailed.
fn notified_selection(issues: &[&str], notify: bool) -> Result<Value> {
    let mut body = selection(issues)?;
    body["sendBulkNotification"] = json!(notify);
    Ok(body)
}

/// Bulk operations and webhooks.
///
/// Every bulk operation returns a [`BulkTask`] as soon as Jira has queued it.
/// Follow it with [`get_bulk_progress`](Self::get_bulk_progress).
impl JiraV3<'_> {
    /// Starts deleting up to [`MAX_BULK_ISSUES`] issues for good. `POST
    /// /rest/api/3/bulk/issues/delete`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`](crate::AtlassianError::Validation) if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn bulk_delete_issues(&self, issues: &[&str], notify: bool) -> Result<BulkTask> {
        let body = notified_selection(issues, notify)?;
        let segments = ["rest", "api", "3", "bulk", "issues", "delete"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Starts setting the same field values on up to [`MAX_BULK_ISSUES`] issues. `POST
    /// /rest/api/3/bulk/issues/fields`.
    ///
    /// `actions` names the fields, such as `priority`, and `edited_fields` holds their
    /// values in the shape Atlassian documents as `editedFieldsInput`, such as
    /// `{"priority": {"priorityId": "3"}}`. The two have to agree.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`](crate::AtlassianError::Validation) if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn bulk_edit_issues(
        &self,
        issues: &[&str],
        actions: &[&str],
        edited_fields: &Value,
        notify: bool,
    ) -> Result<BulkTask> {
        let body = {
            let mut body = notified_selection(issues, notify)?;
            body["selectedActions"] = json!(actions);
            body["editedFieldsInput"] = edited_fields.clone();
            body
        };
        let segments = ["rest", "api", "3", "bulk", "issues", "fields"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Starts moving issues to other projects or issue types. `POST
    /// /rest/api/3/bulk/issues/move`.
    ///
    /// `mapping` is Atlassian's `targetToSourcesMapping`: an object whose keys are
    /// `PROJECT,ISSUETYPE` or `PROJECT,ISSUETYPE,PARENT`, each naming the issues that
    /// go there and how to fill in what the target requires.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn bulk_move_issues(&self, mapping: &Value, notify: bool) -> Result<BulkTask> {
        let body = json!({ "sendBulkNotification": notify, "targetToSourcesMapping": mapping });
        let segments = ["rest", "api", "3", "bulk", "issues", "move"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Lists the transitions a set of issues can go through together, 50 workflows at a
    /// time. `GET /rest/api/3/bulk/issues/transition`.
    ///
    /// The issues travel in the address, and Atlassian refuses an address over 8,192
    /// characters, so a long list has to be split.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`](crate::AtlassianError::Validation) if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_bulk_transitions(
        &self,
        issues: &[&str],
        options: &BulkTransitionQuery,
    ) -> Result<BulkTransitions> {
        let query = {
            check_count("issues", issues.len(), MAX_BULK_ISSUES)?;
            let mut query = options.pairs();
            query.push(("issueIdsOrKeys", issues.join(",")));
            query
        };
        let segments = ["rest", "api", "3", "bulk", "issues", "transition"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Starts running one transition on up to [`MAX_BULK_ISSUES`] issues. `POST
    /// /rest/api/3/bulk/issues/transition`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`](crate::AtlassianError::Validation) if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn bulk_transition_issues(
        &self,
        issues: &[&str],
        transition_id: &str,
        notify: bool,
    ) -> Result<BulkTask> {
        let body = {
            let mut input = selection(issues)?;
            input["transitionId"] = json!(transition_id);
            json!({ "bulkTransitionInputs": [input], "sendBulkNotification": notify })
        };
        let segments = ["rest", "api", "3", "bulk", "issues", "transition"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Starts watching up to [`MAX_BULK_ISSUES`] issues as the caller. `POST
    /// /rest/api/3/bulk/issues/watch`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`](crate::AtlassianError::Validation) if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn bulk_watch_issues(&self, issues: &[&str]) -> Result<BulkTask> {
        let body = selection(issues)?;
        let segments = ["rest", "api", "3", "bulk", "issues", "watch"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Stops watching up to [`MAX_BULK_ISSUES`] issues as the caller. `POST
    /// /rest/api/3/bulk/issues/unwatch`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`](crate::AtlassianError::Validation) if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn bulk_unwatch_issues(&self, issues: &[&str]) -> Result<BulkTask> {
        let body = selection(issues)?;
        let segments = ["rest", "api", "3", "bulk", "issues", "unwatch"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads how far a bulk operation is. `GET /rest/api/3/bulk/queue/{task_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_bulk_progress(&self, task_id: &str) -> Result<BulkProgress> {
        let segments = ["rest", "api", "3", "bulk", "queue", task_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the webhooks the calling app registered. `GET /rest/api/3/webhook`.
    ///
    /// Webhook calls are open to OAuth 2.0 and Connect apps only. Jira refuses them for
    /// an API token.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_webhooks(&self, start_at: u64) -> Result<OffsetPage<Webhook>> {
        let query = [("startAt", start_at.to_string())];
        let segments = ["rest", "api", "3", "webhook"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Registers webhooks that deliver to `url`. `POST /rest/api/3/webhook`.
    ///
    /// A webhook expires after 30 days unless
    /// [`refresh_webhooks`](Self::refresh_webhooks) extends it. The URL has to share
    /// its base with the app's own.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn register_webhooks(
        &self,
        url: &str,
        webhooks: &[WebhookDetails],
    ) -> Result<RegisteredWebhooks> {
        let body = json!({ "url": url, "webhooks": webhooks });
        let segments = ["rest", "api", "3", "webhook"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Extends webhooks by another 30 days. `PUT /rest/api/3/webhook/refresh`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn refresh_webhooks(&self, webhook_ids: &[u64]) -> Result<WebhookExpiry> {
        let body = json!({ "webhookIds": webhook_ids });
        let segments = ["rest", "api", "3", "webhook", "refresh"];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes webhooks the calling app registered. `DELETE /rest/api/3/webhook`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_webhooks(&self, webhook_ids: &[u64]) -> Result<()> {
        let body = json!({ "webhookIds": webhook_ids });
        let segments = ["rest", "api", "3", "webhook"];
        self.transport
            .apply(TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).json(&body))
            .await
    }
}
