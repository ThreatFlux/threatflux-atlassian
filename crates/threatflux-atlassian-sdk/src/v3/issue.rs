//! Issue operations beyond create, read and update.

use std::collections::BTreeMap;

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    JiraV3, V3CreateIssueRequest, V3CreatedIssue, V3Issue, V3NamedRef, V3Status,
    V3UpdateIssueRequest, V3User,
};
use crate::adf::RichText;
use crate::client::{Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};
use crate::rest::{
    next_offset, null_as_default, repeats, set_rich_text, starts_too_early, OffsetPage, Page,
};

/// The most issues [`JiraV3::create_issues`] creates in one call.
pub const MAX_BULK_CREATE: usize = 50;

/// The most issues [`JiraV3::fetch_issues`] reads in one call.
///
/// Jira takes more than [`DEFAULT_BULK_FETCH`] only for a lean request: one that
/// names its fields, without wildcards, at most 100 of them and none that holds a
/// list such as `comment`, and that expands nothing heavy such as `changelog` or
/// `renderedFields`. It answers any other with a 400.
pub const MAX_BULK_FETCH: usize = 1_000;

/// The most issues [`JiraV3::fetch_issues`] reads whatever the request asks for.
pub const DEFAULT_BULK_FETCH: usize = 100;

/// Refuses a list that is empty or longer than Jira takes.
pub(super) fn check_count(what: &str, count: usize, limit: usize) -> Result<()> {
    if (1..=limit).contains(&count) {
        return Ok(());
    }
    Err(AtlassianError::validation(format!(
        "Jira takes between 1 and {limit} {what} per call, not {count}"
    )))
}

/// The issue types that can be created in a project, one page of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateMetaIssueTypes {
    /// The issue types.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issue_types: Vec<IssueTypeDetails>,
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

impl Page for CreateMetaIssueTypes {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        starts_too_early(self.start_at, self.issue_types.len(), sent("startAt"))
    }
}

/// The fields of a create screen, one page of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateMetaFields {
    /// The fields.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub fields: Vec<FieldMetadata>,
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

impl Page for CreateMetaFields {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        starts_too_early(self.start_at, self.fields.len(), sent("startAt"))
    }
}

impl CreateMetaIssueTypes {
    /// The offset of the next page, or `None` once every issue type was read.
    #[must_use]
    pub fn next_start_at(&self) -> Option<u64> {
        next_offset(self.start_at, self.issue_types.len(), self.total, None)
    }
}

impl CreateMetaFields {
    /// The offset of the next page, or `None` once every field was read.
    #[must_use]
    pub fn next_start_at(&self) -> Option<u64> {
        next_offset(self.start_at, self.fields.len(), self.total, None)
    }
}

/// An issue type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IssueTypeDetails {
    /// Issue type id.
    pub id: String,
    /// Issue type name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether issues of this type are subtasks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtask: Option<bool>,
    /// `-1` for a subtask, `0` for a base type, `1` for an epic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy_level: Option<i64>,
    /// URL of the icon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    /// API URL of the issue type.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What a create or edit screen says about one field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FieldMetadata {
    /// Field id, on a create screen. An edit screen has it as the map key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_id: Option<String>,
    /// Field key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Field name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whether the field has to be set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// Whether Jira fills the field in when it is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_default_value: Option<bool>,
    /// The value Jira fills in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<Value>,
    /// What can be done to the field: `set`, `add`, `remove`, `edit`.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub operations: Vec<String>,
    /// The values the field takes, where the list is closed.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allowed_values: Vec<Value>,
    /// The type of the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<FieldSchema>,
    /// Where to look values up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_complete_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The type of a field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FieldSchema {
    /// Data type, such as `string`, `array` or `user`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub field_type: Option<String>,
    /// Type of the elements, for an array.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<String>,
    /// Name of the field, for a system field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    /// Type key of the field, for a custom field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<String>,
    /// Number of the field, for a custom field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_id: Option<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The fields that can be edited on an issue.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EditMeta {
    /// The fields, by field id.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub fields: BTreeMap<String, FieldMetadata>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A workflow transition that is open to an issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct V3Transition {
    /// Transition id.
    pub id: String,
    /// Transition name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The status the transition leads to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<V3Status>,
    /// Whether the transition has a screen, and can therefore take fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_screen: Option<bool>,
    /// Whether the transition is open from every status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_global: Option<bool>,
    /// Whether the transition creates the issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_initial: Option<bool>,
    /// Whether a condition guards the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_conditional: Option<bool>,
    /// The fields on the screen, by field id. Only filled in by a call that asks for
    /// them.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub fields: BTreeMap<String, FieldMetadata>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The reply that wraps a list of transitions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Transitions {
    /// The transitions.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub transitions: Vec<V3Transition>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What a bulk create did.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BulkCreated {
    /// The issues that were created.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issues: Vec<V3CreatedIssue>,
    /// The requests that failed.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub errors: Vec<BulkCreateError>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One request of a bulk create that failed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BulkCreateError {
    /// Position of the request in the list that was sent, from 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_element_number: Option<usize>,
    /// HTTP status the request would have had on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_errors: Option<ElementErrors>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Jira's error collection.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ElementErrors {
    /// Messages about the request as a whole.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub error_messages: Vec<String>,
    /// Messages about one field each, by field id.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub errors: BTreeMap<String, String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What a bulk read found.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FetchedIssues {
    /// The issues.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issues: Vec<V3Issue>,
    /// The issues Jira failed to load. An issue that does not exist or is hidden from
    /// the caller is not among them.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issue_errors: Vec<IssueFetchError>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// An issue Jira failed to load in a bulk read.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IssueFetchError {
    /// Issue id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One entry of an issue's history: everything one save changed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Changelog {
    /// Entry id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Who made the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<V3User>,
    /// When. ISO 8601 text from the changelog of one issue, epoch milliseconds from a
    /// bulk read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<Value>,
    /// The fields that changed.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub items: Vec<ChangeItem>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One changed field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ChangeItem {
    /// Field name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Field id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_id: Option<String>,
    /// `jira` or `custom`.
    #[serde(rename = "fieldtype", default, skip_serializing_if = "Option::is_none")]
    pub field_type: Option<String>,
    /// The old value, as Jira stores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The old value, as text.
    #[serde(
        rename = "fromString",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub from_text: Option<String>,
    /// The new value, as Jira stores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// The new value, as text.
    #[serde(rename = "toString", default, skip_serializing_if = "Option::is_none")]
    pub to_text: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The histories of several issues, one page of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BulkChangelogs {
    /// The entries, by issue.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issue_change_logs: Vec<IssueChangelog>,
    /// Token of the next page. Absent on the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl Page for BulkChangelogs {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        repeats(
            self.next_page_token.as_deref(),
            sent("nextPageToken").as_deref(),
        )
    }
}

/// The entries of one issue in a [`BulkChangelogs`] page.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IssueChangelog {
    /// Issue id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_id: Option<String>,
    /// The entries.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub change_histories: Vec<Changelog>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What an archive or unarchive call did.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ArchiveResult {
    /// How many issues changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number_of_issues_updated: Option<u64>,
    /// The issues that did not, grouped by reason.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub errors: BTreeMap<String, Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How an edit is applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EditOptions {
    /// Whether watchers are emailed. They are by default. Turning it off takes admin
    /// rights.
    pub notify_users: Option<bool>,
    /// Whether hidden fields can be set. For apps with admin rights.
    pub override_screen_security: Option<bool>,
    /// Whether an issue that is not editable can be edited. For apps with admin rights.
    pub override_editable_flag: Option<bool>,
}

impl EditOptions {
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

    /// Sets [`override_screen_security`](Self::override_screen_security).
    #[must_use]
    pub const fn with_override_screen_security(mut self, override_screen_security: bool) -> Self {
        self.override_screen_security = Some(override_screen_security);
        self
    }

    /// Sets [`override_editable_flag`](Self::override_editable_flag).
    #[must_use]
    pub const fn with_override_editable_flag(mut self, override_editable_flag: bool) -> Self {
        self.override_editable_flag = Some(override_editable_flag);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.notify_users {
            pairs.push(("notifyUsers", value.to_string()));
        }
        if let Some(value) = self.override_screen_security {
            pairs.push(("overrideScreenSecurity", value.to_string()));
        }
        if let Some(value) = self.override_editable_flag {
            pairs.push(("overrideEditableFlag", value.to_string()));
        }
        pairs
    }
}

/// Which issues to read in one go, and how much of each.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FetchIssues {
    /// Ids or keys, up to [`DEFAULT_BULK_FETCH`], or [`MAX_BULK_FETCH`] for a lean
    /// request.
    #[serde(rename = "issueIdsOrKeys")]
    pub issues: Vec<String>,
    /// Fields to return. Every navigable field by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<String>>,
    /// Extra detail, such as `renderedFields`, `names` or `changelog`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expand: Option<Vec<String>>,
    /// Issue properties to return, up to 5.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<Vec<String>>,
}

impl FetchIssues {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(issues: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            issues: issues.into_iter().map(Into::into).collect(),
            fields: None,
            expand: None,
            properties: None,
        }
    }

    /// Sets [`fields`](Self::fields).
    #[must_use]
    pub fn with_fields(mut self, fields: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.fields = Some(fields.into_iter().map(Into::into).collect());
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = Some(expand.into_iter().map(Into::into).collect());
        self
    }

    /// Sets [`properties`](Self::properties).
    #[must_use]
    pub fn with_properties(
        mut self,
        properties: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.properties = Some(properties.into_iter().map(Into::into).collect());
        self
    }
}

/// Which issues to read the history of.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FetchChangelogs {
    /// Ids or keys, up to 1,000.
    #[serde(rename = "issueIdsOrKeys")]
    pub issues: Vec<String>,
    /// Only changes to these fields, up to 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_ids: Option<Vec<String>>,
    /// Page size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u32>,
    /// Token of the page to read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
}

impl FetchChangelogs {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(issues: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            issues: issues.into_iter().map(Into::into).collect(),
            field_ids: None,
            max_results: None,
            next_page_token: None,
        }
    }

    /// Sets [`field_ids`](Self::field_ids).
    #[must_use]
    pub fn with_field_ids(
        mut self,
        field_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.field_ids = Some(field_ids.into_iter().map(Into::into).collect());
        self
    }

    /// Sets [`max_results`](Self::max_results).
    #[must_use]
    pub const fn with_max_results(mut self, max_results: u32) -> Self {
        self.max_results = Some(max_results);
        self
    }

    /// Sets [`next_page_token`](Self::next_page_token).
    #[must_use]
    pub fn with_next_page_token(mut self, next_page_token: impl Into<String>) -> Self {
        self.next_page_token = Some(next_page_token.into());
        self
    }
}

/// A workflow transition to run.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TransitionRequest {
    /// Transition id, from [`JiraV3::list_transitions`].
    pub id: String,
    /// Fields to set on the transition's screen, by field id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, Value>>,
    /// A comment to add. The transition's screen has to have the comment field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<RichText>,
}

impl TransitionRequest {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            fields: None,
            comment: None,
        }
    }

    /// Sets [`fields`](Self::fields).
    #[must_use]
    pub fn with_fields(mut self, fields: BTreeMap<String, Value>) -> Self {
        self.fields = Some(fields);
        self
    }

    /// Sets [`comment`](Self::comment).
    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<RichText>) -> Self {
        self.comment = Some(comment.into());
        self
    }
}

/// An email about an issue.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Notification {
    /// Who gets it.
    pub to: Recipients,
    /// Subject. The issue key and summary by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Body as plain text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_body: Option<String>,
    /// Body as HTML.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_body: Option<String>,
}

impl Notification {
    /// Creates the request from its required members.
    #[must_use]
    pub const fn new(to: Recipients) -> Self {
        Self {
            to,
            subject: None,
            text_body: None,
            html_body: None,
        }
    }

    /// Sets [`subject`](Self::subject).
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Sets [`text_body`](Self::text_body).
    #[must_use]
    pub fn with_text_body(mut self, text_body: impl Into<String>) -> Self {
        self.text_body = Some(text_body.into());
        self
    }

    /// Sets [`html_body`](Self::html_body).
    #[must_use]
    pub fn with_html_body(mut self, html_body: impl Into<String>) -> Self {
        self.html_body = Some(html_body.into());
        self
    }
}

/// Who gets a [`Notification`].
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Recipients {
    /// The reporter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reporter: Option<bool>,
    /// The assignee.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<bool>,
    /// Everyone watching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watchers: Option<bool>,
    /// Everyone who voted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voters: Option<bool>,
    /// Named users, each by account id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub users: Option<Vec<V3User>>,
    /// Named groups, each by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<V3NamedRef>>,
}

impl Recipients {
    /// A request that sets nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`reporter`](Self::reporter).
    #[must_use]
    pub const fn with_reporter(mut self, reporter: bool) -> Self {
        self.reporter = Some(reporter);
        self
    }

    /// Sets [`assignee`](Self::assignee).
    #[must_use]
    pub const fn with_assignee(mut self, assignee: bool) -> Self {
        self.assignee = Some(assignee);
        self
    }

    /// Sets [`watchers`](Self::watchers).
    #[must_use]
    pub const fn with_watchers(mut self, watchers: bool) -> Self {
        self.watchers = Some(watchers);
        self
    }

    /// Sets [`voters`](Self::voters).
    #[must_use]
    pub const fn with_voters(mut self, voters: bool) -> Self {
        self.voters = Some(voters);
        self
    }

    /// Sets [`users`](Self::users).
    #[must_use]
    pub fn with_users(mut self, users: impl IntoIterator<Item = V3User>) -> Self {
        self.users = Some(users.into_iter().collect());
        self
    }

    /// Sets [`groups`](Self::groups).
    #[must_use]
    pub fn with_groups(mut self, groups: impl IntoIterator<Item = V3NamedRef>) -> Self {
        self.groups = Some(groups.into_iter().collect());
        self
    }
}

impl JiraV3<'_> {
    /// Deletes an issue for good. `DELETE /rest/api/3/issue/{issue}`.
    ///
    /// Jira refuses to delete an issue that has subtasks unless `delete_subtasks` is
    /// set, and then deletes them too.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_issue(&self, issue: &str, delete_subtasks: bool) -> Result<()> {
        let query = [("deleteSubtasks", delete_subtasks.to_string())];
        let segments = ["rest", "api", "3", "issue", issue];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Updates an issue and says how the edit is applied. `PUT
    /// /rest/api/3/issue/{issue}`.
    ///
    /// The same call as [`update_issue`](Self::update_issue), with options such as
    /// leaving watchers unnotified.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the request would change nothing, before anything is sent. Otherwise whatever the transport returns.
    pub async fn update_issue_with(
        &self,
        issue: &str,
        request: &V3UpdateIssueRequest,
        options: &EditOptions,
    ) -> Result<()> {
        let query = options.pairs();
        let body = {
            if request.is_empty() {
                return Err(AtlassianError::validation(
                    "a v3 issue update must set at least one field or one update operation",
                ));
            }
            serde_json::to_value(request)?
        };
        let segments = ["rest", "api", "3", "issue", issue];
        self.transport
            .apply(
                TransportRequest::new(Method::PUT, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Lists the issue types the caller can create in a project. `GET
    /// /rest/api/3/issue/createmeta/{project}/issuetypes`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_create_issue_types(
        &self,
        project: &str,
        start_at: u64,
    ) -> Result<CreateMetaIssueTypes> {
        let query = [("startAt", start_at.to_string())];
        let segments = [
            "rest",
            "api",
            "3",
            "issue",
            "createmeta",
            project,
            "issuetypes",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the fields of a project's create screen for one issue type. `GET
    /// /rest/api/3/issue/createmeta/{project}/issuetypes/{issue_type_id}`.
    ///
    /// This is how a caller finds out which fields are required before it creates an
    /// issue.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_create_fields(
        &self,
        project: &str,
        issue_type_id: &str,
        start_at: u64,
    ) -> Result<CreateMetaFields> {
        let query = [("startAt", start_at.to_string())];
        let segments = [
            "rest",
            "api",
            "3",
            "issue",
            "createmeta",
            project,
            "issuetypes",
            issue_type_id,
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads which fields of an issue the caller can edit, and how. `GET
    /// /rest/api/3/issue/{issue}/editmeta`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_edit_meta(&self, issue: &str) -> Result<EditMeta> {
        let segments = ["rest", "api", "3", "issue", issue, "editmeta"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Creates up to [`MAX_BULK_CREATE`] issues in one call. `POST
    /// /rest/api/3/issue/bulk`.
    ///
    /// Some requests can fail while others succeed, so check
    /// [`errors`](BulkCreated::errors) as well. When every one of them fails, Jira
    /// answers with an error instead. Never repeat the call as a whole: it would create
    /// the ones that worked again.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of requests is out of range or one of them cannot be written, before anything is sent. Otherwise whatever the transport returns.
    pub async fn create_issues(&self, requests: Vec<V3CreateIssueRequest>) -> Result<BulkCreated> {
        let body = {
            check_count("new issues", requests.len(), MAX_BULK_CREATE)?;
            let updates = requests
                .into_iter()
                .map(V3CreateIssueRequest::into_wire)
                .collect::<Result<Vec<_>>>()?;
            json!({ "issueUpdates": updates })
        };
        let segments = ["rest", "api", "3", "issue", "bulk"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads up to [`MAX_BULK_FETCH`] issues by id or key in one call. `POST
    /// /rest/api/3/issue/bulkfetch`.
    ///
    /// Issues come back in ascending id order, whatever order they were asked for in.
    /// One that does not exist, or that the caller cannot see, is left out without a
    /// word: compare the reply with what was asked for.
    /// [`issue_errors`](FetchedIssues::issue_errors) covers only issues Jira failed to
    /// load.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn fetch_issues(&self, request: &FetchIssues) -> Result<FetchedIssues> {
        let body = {
            check_count("issues", request.issues.len(), MAX_BULK_FETCH)?;
            serde_json::to_value(request)?
        };
        let segments = ["rest", "api", "3", "issue", "bulkfetch"];
        self.transport
            .fetch(
                TransportRequest::new(Method::POST, &segments, Idempotency::ReadOnly).json(&body),
            )
            .await
    }

    /// Reads one page of an issue's history, oldest first. `GET
    /// /rest/api/3/issue/{issue}/changelog`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_changelogs(
        &self,
        issue: &str,
        start_at: u64,
        max_results: u32,
    ) -> Result<OffsetPage<Changelog>> {
        let query = [
            ("startAt", start_at.to_string()),
            ("maxResults", max_results.to_string()),
        ];
        let segments = ["rest", "api", "3", "issue", issue, "changelog"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads the histories of many issues. `POST /rest/api/3/changelog/bulkfetch`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn fetch_changelogs(&self, request: &FetchChangelogs) -> Result<BulkChangelogs> {
        let body = serde_json::to_value(request)?;
        let segments = ["rest", "api", "3", "changelog", "bulkfetch"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::POST, &segments, Idempotency::ReadOnly).json(&body),
            )
            .await
    }

    /// Archives up to 1,000 issues. `PUT /rest/api/3/issue/archive`.
    ///
    /// Archiving takes a Premium or Enterprise plan and admin rights. Subtasks go with
    /// their parent and cannot be named on their own.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn archive_issues(&self, issues: &[&str]) -> Result<ArchiveResult> {
        let body = {
            check_count("issues", issues.len(), 1_000)?;
            json!({ "issueIdsOrKeys": issues })
        };
        let segments = ["rest", "api", "3", "issue", "archive"];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Brings up to 1,000 archived issues back. `PUT /rest/api/3/issue/unarchive`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn unarchive_issues(&self, issues: &[&str]) -> Result<ArchiveResult> {
        let body = {
            check_count("issues", issues.len(), 1_000)?;
            json!({ "issueIdsOrKeys": issues })
        };
        let segments = ["rest", "api", "3", "issue", "unarchive"];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Assigns an issue, or leaves it unassigned with `None`. `PUT
    /// /rest/api/3/issue/{issue}/assignee`.
    ///
    /// The account id `-1` stands for the project's default assignee.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn assign_issue(&self, issue: &str, account_id: Option<&str>) -> Result<()> {
        let body = json!({ "accountId": account_id });
        let segments = ["rest", "api", "3", "issue", issue, "assignee"];
        self.transport
            .apply(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Emails people about an issue. `POST /rest/api/3/issue/{issue}/notify`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn notify(&self, issue: &str, notification: &Notification) -> Result<()> {
        let body = serde_json::to_value(notification)?;
        let segments = ["rest", "api", "3", "issue", issue, "notify"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Lists the transitions open to an issue right now, for this caller.
    /// `GET /rest/api/3/issue/{issue}/transitions`.
    ///
    /// Each one carries the fields of its screen, so a caller can see what a
    /// transition requires before it runs it.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_transitions(&self, issue: &str) -> Result<Vec<V3Transition>> {
        let query = [("expand", "transitions.fields")];
        let segments = ["rest", "api", "3", "issue", issue, "transitions"];
        let reply: Transitions = self
            .transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await?;
        Ok(reply.transitions)
    }

    /// Runs a workflow transition, with fields and a comment if it takes them.
    /// `POST /rest/api/3/issue/{issue}/transitions`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the comment cannot be written, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn transition_issue(&self, issue: &str, request: &TransitionRequest) -> Result<()> {
        let mut body = json!({ "transition": { "id": request.id } });
        if let Some(fields) = &request.fields {
            body["fields"] = json!(fields);
        }
        if let Some(comment) = &request.comment {
            let mut added = json!({});
            set_rich_text(&mut added, "body", Some(comment))?;
            body["update"] = json!({ "comment": [{ "add": added }] });
        }
        let segments = ["rest", "api", "3", "issue", issue, "transitions"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }
}
