//! Projects, versions, components, fields, users and saved filters.

use std::collections::BTreeMap;

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{FieldSchema, IssueTypeDetails, JiraV3, V3NamedRef, V3Status, V3User};
use crate::client::{Idempotency, TransportRequest};
use crate::error::Result;
use crate::rest::{null_as_default, OffsetPage};

/// A project.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct V3Project {
    /// Project id.
    pub id: String,
    /// Project key.
    pub key: String,
    /// Project name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description, as plain text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Project lead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead: Option<V3User>,
    /// Link to information about the project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Project type, such as `software`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_type_key: Option<String>,
    /// `classic` for a company-managed project, `next-gen` for a team-managed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub style: Option<String>,
    /// Whether the project is team-managed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simplified: Option<bool>,
    /// Whether the project is archived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    /// Whether only its members can see the project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_private: Option<bool>,
    /// The project's issue types.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issue_types: Vec<IssueTypeDetails>,
    /// The project's versions.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub versions: Vec<V3Version>,
    /// The project's components.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub components: Vec<V3Component>,
    /// API URL of the project.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What creating a project answers with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreatedProject {
    /// Project id.
    pub id: u64,
    /// Project key.
    pub key: String,
    /// API URL of the project.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A version of a project.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct V3Version {
    /// Version id.
    pub id: String,
    /// Version name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Project id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<u64>,
    /// Whether the version is archived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    /// Whether the version is released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released: Option<bool>,
    /// Whether the version is overdue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overdue: Option<bool>,
    /// Start date, as `2026-07-06`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    /// Release date, as `2026-07-06`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
    /// API URL of the version.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How many issues name a version.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VersionIssueCounts {
    /// Issues with the version as fix version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues_fixed_count: Option<u64>,
    /// Issues with the version as affected version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues_affected_count: Option<u64>,
    /// Issues with the version in a custom field.
    #[serde(
        rename = "issueCountWithCustomFieldsShowingVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub issues_with_custom_fields_count: Option<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How much of a version is left to do.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VersionUnresolvedCount {
    /// Issues with the version as fix version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues_count: Option<u64>,
    /// Those of them that are unresolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues_unresolved_count: Option<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A component of a project.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct V3Component {
    /// Component id.
    pub id: String,
    /// Component name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Component lead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead: Option<V3User>,
    /// Who gets new issues: `PROJECT_DEFAULT`, `COMPONENT_LEAD`, `PROJECT_LEAD` or
    /// `UNASSIGNED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee_type: Option<String>,
    /// Project key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Project id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<u64>,
    /// How many issues have the component. Only filled in by a list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_count: Option<u64>,
    /// API URL of the component.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A field of the site.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct V3Field {
    /// Field id, such as `customfield_10010`.
    pub id: String,
    /// Field key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Field name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whether it is a custom field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<bool>,
    /// Whether it can be placed on a screen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orderable: Option<bool>,
    /// Whether it can be a column in the issue navigator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub navigable: Option<bool>,
    /// Whether JQL can search it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub searchable: Option<bool>,
    /// Its names in JQL.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub clause_names: Vec<String>,
    /// The type of the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<FieldSchema>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A saved filter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct V3Filter {
    /// Filter id.
    pub id: String,
    /// Filter name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The JQL it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jql: Option<String>,
    /// Who owns it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<V3User>,
    /// Whether the caller starred it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favourite: Option<bool>,
    /// How many people starred it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favourited_count: Option<u64>,
    /// Who can see it.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub share_permissions: Vec<Value>,
    /// Who can edit it.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub edit_permissions: Vec<Value>,
    /// Address of the filter's page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_url: Option<String>,
    /// API URL of the filter.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What the site says about itself.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServerInfo {
    /// Base URL of the site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Jira version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `Cloud` or `Server`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_type: Option<String>,
    /// Build number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_number: Option<u64>,
    /// Current time on the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_time: Option<String>,
    /// Name of the site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_title: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The caller's permissions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PermissionSet {
    /// The permissions, by key such as `EDIT_ISSUES`.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub permissions: BTreeMap<String, PermissionGrant>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One permission of a [`PermissionSet`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PermissionGrant {
    /// Permission key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Permission name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `GLOBAL` or `PROJECT`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub permission_type: Option<String>,
    /// Whether the caller has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub have_permission: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Which projects to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct V3ProjectQuery {
    /// Text the project key or name contains.
    pub query: Option<String>,
    /// Only projects with these keys, up to 50.
    pub keys: Vec<String>,
    /// Only projects of these types, comma-separated.
    pub type_key: Option<String>,
    /// `live`, `archived` or `deleted`. Live projects only by default.
    pub status: Vec<String>,
    /// Extra detail, such as `description`, `lead`, `issueTypes` or `url`.
    pub expand: Vec<String>,
    /// Such as `key`, `name` or `-lastIssueUpdatedTime`.
    pub order_by: Option<String>,
    /// Offset of the first project.
    pub start_at: Option<u64>,
    /// Page size, up to 100.
    pub max_results: Option<u32>,
}

impl V3ProjectQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`query`](Self::query).
    #[must_use]
    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    /// Sets [`keys`](Self::keys).
    #[must_use]
    pub fn with_keys(mut self, keys: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.keys = keys.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`type_key`](Self::type_key).
    #[must_use]
    pub fn with_type_key(mut self, type_key: impl Into<String>) -> Self {
        self.type_key = Some(type_key.into());
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.status = status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`order_by`](Self::order_by).
    #[must_use]
    pub fn with_order_by(mut self, order_by: impl Into<String>) -> Self {
        self.order_by = Some(order_by.into());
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
        if let Some(value) = &self.query {
            pairs.push(("query", value.clone()));
        }
        pairs.extend(self.keys.iter().map(|value| ("keys", value.clone())));
        if let Some(value) = &self.type_key {
            pairs.push(("typeKey", value.clone()));
        }
        pairs.extend(self.status.iter().map(|value| ("status", value.clone())));
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
        }
        if let Some(value) = &self.order_by {
            pairs.push(("orderBy", value.clone()));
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

/// Which versions of a project to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct V3VersionQuery {
    /// Text the version name or description contains.
    pub query: Option<String>,
    /// Any of `released`, `unreleased` and `archived`.
    pub status: Vec<String>,
    /// Such as `name`, `releaseDate` or `-sequence`.
    pub order_by: Option<String>,
    /// Offset of the first version.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl V3VersionQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`query`](Self::query).
    #[must_use]
    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.status = status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`order_by`](Self::order_by).
    #[must_use]
    pub fn with_order_by(mut self, order_by: impl Into<String>) -> Self {
        self.order_by = Some(order_by.into());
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
        if let Some(value) = &self.query {
            pairs.push(("query", value.clone()));
        }
        if !self.status.is_empty() {
            pairs.push(("status", self.status.join(",")));
        }
        if let Some(value) = &self.order_by {
            pairs.push(("orderBy", value.clone()));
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

/// Which components of a project to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct V3ComponentQuery {
    /// Text the component name or description contains.
    pub query: Option<String>,
    /// Such as `name` or `-issueCount`.
    pub order_by: Option<String>,
    /// Offset of the first component.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl V3ComponentQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`query`](Self::query).
    #[must_use]
    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    /// Sets [`order_by`](Self::order_by).
    #[must_use]
    pub fn with_order_by(mut self, order_by: impl Into<String>) -> Self {
        self.order_by = Some(order_by.into());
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
        if let Some(value) = &self.query {
            pairs.push(("query", value.clone()));
        }
        if let Some(value) = &self.order_by {
            pairs.push(("orderBy", value.clone()));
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

/// Which fields to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct V3FieldQuery {
    /// `custom` or `system`.
    pub field_type: Vec<String>,
    /// Only these fields.
    pub id: Vec<String>,
    /// Text the field name or description contains.
    pub query: Option<String>,
    /// Such as `name` or `-lastUsed`.
    pub order_by: Option<String>,
    /// Offset of the first field.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl V3FieldQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`field_type`](Self::field_type).
    #[must_use]
    pub fn with_field_type(
        mut self,
        field_type: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.field_type = field_type.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`id`](Self::id).
    #[must_use]
    pub fn with_id(mut self, id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.id = id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`query`](Self::query).
    #[must_use]
    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    /// Sets [`order_by`](Self::order_by).
    #[must_use]
    pub fn with_order_by(mut self, order_by: impl Into<String>) -> Self {
        self.order_by = Some(order_by.into());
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
        pairs.extend(self.field_type.iter().map(|value| ("type", value.clone())));
        pairs.extend(self.id.iter().map(|value| ("id", value.clone())));
        if let Some(value) = &self.query {
            pairs.push(("query", value.clone()));
        }
        if let Some(value) = &self.order_by {
            pairs.push(("orderBy", value.clone()));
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

/// Which users to find.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UserQuery {
    /// Text the display name or email address starts with.
    pub query: Option<String>,
    /// One account id.
    pub account_id: Option<String>,
    /// Only users who can be assigned issues in this project. For
    /// [`JiraV3::find_assignable_users`].
    pub project: Option<String>,
    /// Only users who can be assigned this issue. For
    /// [`JiraV3::find_assignable_users`].
    pub issue_key: Option<String>,
    /// Offset of the first user.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl UserQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`query`](Self::query).
    #[must_use]
    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    /// Sets [`account_id`](Self::account_id).
    #[must_use]
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }

    /// Sets [`project`](Self::project).
    #[must_use]
    pub fn with_project(mut self, project: impl Into<String>) -> Self {
        self.project = Some(project.into());
        self
    }

    /// Sets [`issue_key`](Self::issue_key).
    #[must_use]
    pub fn with_issue_key(mut self, issue_key: impl Into<String>) -> Self {
        self.issue_key = Some(issue_key.into());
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
        if let Some(value) = &self.query {
            pairs.push(("query", value.clone()));
        }
        if let Some(value) = &self.account_id {
            pairs.push(("accountId", value.clone()));
        }
        if let Some(value) = &self.project {
            pairs.push(("project", value.clone()));
        }
        if let Some(value) = &self.issue_key {
            pairs.push(("issueKey", value.clone()));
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

/// Which saved filters to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct V3FilterQuery {
    /// Text the filter name contains.
    pub filter_name: Option<String>,
    /// Only filters this user owns.
    pub account_id: Option<String>,
    /// Only filters shared with this project.
    pub project_id: Option<u64>,
    /// Only these filters.
    pub id: Vec<u64>,
    /// Such as `name` or `-favourite_count`.
    pub order_by: Option<String>,
    /// Extra detail, such as `jql`, `owner`, `description` or `sharePermissions`.
    /// Without it a filter has little more than its id and name.
    pub expand: Vec<String>,
    /// Offset of the first filter.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl V3FilterQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`filter_name`](Self::filter_name).
    #[must_use]
    pub fn with_filter_name(mut self, filter_name: impl Into<String>) -> Self {
        self.filter_name = Some(filter_name.into());
        self
    }

    /// Sets [`account_id`](Self::account_id).
    #[must_use]
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }

    /// Sets [`project_id`](Self::project_id).
    #[must_use]
    pub const fn with_project_id(mut self, project_id: u64) -> Self {
        self.project_id = Some(project_id);
        self
    }

    /// Sets [`id`](Self::id).
    #[must_use]
    pub fn with_id(mut self, id: impl IntoIterator<Item = u64>) -> Self {
        self.id = id.into_iter().collect();
        self
    }

    /// Sets [`order_by`](Self::order_by).
    #[must_use]
    pub fn with_order_by(mut self, order_by: impl Into<String>) -> Self {
        self.order_by = Some(order_by.into());
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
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
        if let Some(value) = &self.filter_name {
            pairs.push(("filterName", value.clone()));
        }
        if let Some(value) = &self.account_id {
            pairs.push(("accountId", value.clone()));
        }
        if let Some(value) = self.project_id {
            pairs.push(("projectId", value.to_string()));
        }
        pairs.extend(self.id.iter().map(|value| ("id", value.to_string())));
        if let Some(value) = &self.order_by {
            pairs.push(("orderBy", value.clone()));
        }
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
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

/// A new project. A template brings its own schemes, so it cannot be combined with an
/// issue type or workflow scheme.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateProject {
    /// Project key.
    pub key: String,
    /// Project name.
    pub name: String,
    /// `software`, `service_desk` or `business`.
    pub project_type_key: String,
    /// Account id of the lead.
    pub lead_account_id: String,
    /// Template, such as `com.pyxis.greenhopper.jira:gh-simplified-scrum-classic`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_template_key: Option<String>,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Link to information about the project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Who gets new issues: `PROJECT_LEAD` or `UNASSIGNED`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_type: Option<String>,
    /// Project category.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category_id: Option<u64>,
    /// Permission scheme.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_scheme: Option<u64>,
    /// Notification scheme.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_scheme: Option<u64>,
    /// Issue type scheme.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue_type_scheme: Option<u64>,
    /// Workflow scheme.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_scheme: Option<u64>,
}

impl CreateProject {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        name: impl Into<String>,
        project_type_key: impl Into<String>,
        lead_account_id: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            name: name.into(),
            project_type_key: project_type_key.into(),
            lead_account_id: lead_account_id.into(),
            project_template_key: None,
            description: None,
            url: None,
            assignee_type: None,
            category_id: None,
            permission_scheme: None,
            notification_scheme: None,
            issue_type_scheme: None,
            workflow_scheme: None,
        }
    }

    /// Sets [`project_template_key`](Self::project_template_key).
    #[must_use]
    pub fn with_project_template_key(mut self, project_template_key: impl Into<String>) -> Self {
        self.project_template_key = Some(project_template_key.into());
        self
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets [`url`](Self::url).
    #[must_use]
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    /// Sets [`assignee_type`](Self::assignee_type).
    #[must_use]
    pub fn with_assignee_type(mut self, assignee_type: impl Into<String>) -> Self {
        self.assignee_type = Some(assignee_type.into());
        self
    }

    /// Sets [`category_id`](Self::category_id).
    #[must_use]
    pub const fn with_category_id(mut self, category_id: u64) -> Self {
        self.category_id = Some(category_id);
        self
    }

    /// Sets [`permission_scheme`](Self::permission_scheme).
    #[must_use]
    pub const fn with_permission_scheme(mut self, permission_scheme: u64) -> Self {
        self.permission_scheme = Some(permission_scheme);
        self
    }

    /// Sets [`notification_scheme`](Self::notification_scheme).
    #[must_use]
    pub const fn with_notification_scheme(mut self, notification_scheme: u64) -> Self {
        self.notification_scheme = Some(notification_scheme);
        self
    }

    /// Sets [`issue_type_scheme`](Self::issue_type_scheme).
    #[must_use]
    pub const fn with_issue_type_scheme(mut self, issue_type_scheme: u64) -> Self {
        self.issue_type_scheme = Some(issue_type_scheme);
        self
    }

    /// Sets [`workflow_scheme`](Self::workflow_scheme).
    #[must_use]
    pub const fn with_workflow_scheme(mut self, workflow_scheme: u64) -> Self {
        self.workflow_scheme = Some(workflow_scheme);
        self
    }
}

/// A change to a project.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateProject {
    /// Project key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Project name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Account id of the lead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lead_account_id: Option<String>,
    /// Link to information about the project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Who gets new issues: `PROJECT_LEAD` or `UNASSIGNED`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_type: Option<String>,
    /// Project category, or `-1` for none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category_id: Option<i64>,
}

impl UpdateProject {
    /// A request that sets nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`key`](Self::key).
    #[must_use]
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Sets [`name`](Self::name).
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets [`lead_account_id`](Self::lead_account_id).
    #[must_use]
    pub fn with_lead_account_id(mut self, lead_account_id: impl Into<String>) -> Self {
        self.lead_account_id = Some(lead_account_id.into());
        self
    }

    /// Sets [`url`](Self::url).
    #[must_use]
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    /// Sets [`assignee_type`](Self::assignee_type).
    #[must_use]
    pub fn with_assignee_type(mut self, assignee_type: impl Into<String>) -> Self {
        self.assignee_type = Some(assignee_type.into());
        self
    }

    /// Sets [`category_id`](Self::category_id).
    #[must_use]
    pub const fn with_category_id(mut self, category_id: i64) -> Self {
        self.category_id = Some(category_id);
        self
    }
}

/// A new version.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateVersion {
    /// Version name, up to 255 characters.
    pub name: String,
    /// Id of the project, not its key.
    pub project_id: u64,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Start date, as `2026-07-06`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    /// Release date, as `2026-07-06`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
    /// Whether it is archived.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
}

impl CreateVersion {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(name: impl Into<String>, project_id: u64) -> Self {
        Self {
            name: name.into(),
            project_id,
            description: None,
            start_date: None,
            release_date: None,
            archived: None,
        }
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets [`start_date`](Self::start_date).
    #[must_use]
    pub fn with_start_date(mut self, start_date: impl Into<String>) -> Self {
        self.start_date = Some(start_date.into());
        self
    }

    /// Sets [`release_date`](Self::release_date).
    #[must_use]
    pub fn with_release_date(mut self, release_date: impl Into<String>) -> Self {
        self.release_date = Some(release_date.into());
        self
    }

    /// Sets [`archived`](Self::archived).
    #[must_use]
    pub const fn with_archived(mut self, archived: bool) -> Self {
        self.archived = Some(archived);
        self
    }
}

/// A change to a version.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateVersion {
    /// Version name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Start date, as `2026-07-06`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    /// Release date, as `2026-07-06`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
    /// Whether it is released.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released: Option<bool>,
    /// Whether it is archived.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    /// API URL of the version that takes over the unresolved issues, when releasing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub move_unfixed_issues_to: Option<String>,
}

impl UpdateVersion {
    /// A request that sets nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`name`](Self::name).
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets [`start_date`](Self::start_date).
    #[must_use]
    pub fn with_start_date(mut self, start_date: impl Into<String>) -> Self {
        self.start_date = Some(start_date.into());
        self
    }

    /// Sets [`release_date`](Self::release_date).
    #[must_use]
    pub fn with_release_date(mut self, release_date: impl Into<String>) -> Self {
        self.release_date = Some(release_date.into());
        self
    }

    /// Sets [`released`](Self::released).
    #[must_use]
    pub const fn with_released(mut self, released: bool) -> Self {
        self.released = Some(released);
        self
    }

    /// Sets [`archived`](Self::archived).
    #[must_use]
    pub const fn with_archived(mut self, archived: bool) -> Self {
        self.archived = Some(archived);
        self
    }

    /// Sets [`move_unfixed_issues_to`](Self::move_unfixed_issues_to).
    #[must_use]
    pub fn with_move_unfixed_issues_to(
        mut self,
        move_unfixed_issues_to: impl Into<String>,
    ) -> Self {
        self.move_unfixed_issues_to = Some(move_unfixed_issues_to.into());
        self
    }
}

/// What happens to the issues of a version that is deleted.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct DeleteVersion {
    /// Version to put in its place as fix version. The version is only taken off by
    /// default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub move_fix_issues_to: Option<u64>,
    /// Version to put in its place as affected version. The version is only taken off
    /// by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub move_affected_issues_to: Option<u64>,
}

impl DeleteVersion {
    /// A request that sets nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`move_fix_issues_to`](Self::move_fix_issues_to).
    #[must_use]
    pub const fn with_move_fix_issues_to(mut self, move_fix_issues_to: u64) -> Self {
        self.move_fix_issues_to = Some(move_fix_issues_to);
        self
    }

    /// Sets [`move_affected_issues_to`](Self::move_affected_issues_to).
    #[must_use]
    pub const fn with_move_affected_issues_to(mut self, move_affected_issues_to: u64) -> Self {
        self.move_affected_issues_to = Some(move_affected_issues_to);
        self
    }
}

/// A new component.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateComponent {
    /// Component name, up to 255 characters.
    pub name: String,
    /// Key of the project.
    pub project: String,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Account id of the lead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lead_account_id: Option<String>,
    /// Who gets new issues: `PROJECT_DEFAULT`, `COMPONENT_LEAD`, `PROJECT_LEAD` or
    /// `UNASSIGNED`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_type: Option<String>,
}

impl CreateComponent {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(name: impl Into<String>, project: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            project: project.into(),
            description: None,
            lead_account_id: None,
            assignee_type: None,
        }
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets [`lead_account_id`](Self::lead_account_id).
    #[must_use]
    pub fn with_lead_account_id(mut self, lead_account_id: impl Into<String>) -> Self {
        self.lead_account_id = Some(lead_account_id.into());
        self
    }

    /// Sets [`assignee_type`](Self::assignee_type).
    #[must_use]
    pub fn with_assignee_type(mut self, assignee_type: impl Into<String>) -> Self {
        self.assignee_type = Some(assignee_type.into());
        self
    }
}

/// A change to a component.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateComponent {
    /// Component name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Account id of the lead. An empty string removes the lead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lead_account_id: Option<String>,
    /// Who gets new issues.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_type: Option<String>,
}

impl UpdateComponent {
    /// A request that sets nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`name`](Self::name).
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets [`lead_account_id`](Self::lead_account_id).
    #[must_use]
    pub fn with_lead_account_id(mut self, lead_account_id: impl Into<String>) -> Self {
        self.lead_account_id = Some(lead_account_id.into());
        self
    }

    /// Sets [`assignee_type`](Self::assignee_type).
    #[must_use]
    pub fn with_assignee_type(mut self, assignee_type: impl Into<String>) -> Self {
        self.assignee_type = Some(assignee_type.into());
        self
    }
}

/// A saved filter to create, or the new state of one.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SaveFilter {
    /// Filter name. No two filters of one owner share a name.
    pub name: String,
    /// The JQL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jql: Option<String>,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether the caller stars it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub favourite: Option<bool>,
    /// Who can see it, such as `{"type": "project", "project": {"id": "10000"}}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_permissions: Option<Vec<Value>>,
    /// Who can edit it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edit_permissions: Option<Vec<Value>>,
}

impl SaveFilter {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            jql: None,
            description: None,
            favourite: None,
            share_permissions: None,
            edit_permissions: None,
        }
    }

    /// Sets [`jql`](Self::jql).
    #[must_use]
    pub fn with_jql(mut self, jql: impl Into<String>) -> Self {
        self.jql = Some(jql.into());
        self
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets [`favourite`](Self::favourite).
    #[must_use]
    pub const fn with_favourite(mut self, favourite: bool) -> Self {
        self.favourite = Some(favourite);
        self
    }

    /// Sets [`share_permissions`](Self::share_permissions).
    #[must_use]
    pub fn with_share_permissions(
        mut self,
        share_permissions: impl IntoIterator<Item = Value>,
    ) -> Self {
        self.share_permissions = Some(share_permissions.into_iter().collect());
        self
    }

    /// Sets [`edit_permissions`](Self::edit_permissions).
    #[must_use]
    pub fn with_edit_permissions(
        mut self,
        edit_permissions: impl IntoIterator<Item = Value>,
    ) -> Self {
        self.edit_permissions = Some(edit_permissions.into_iter().collect());
        self
    }
}

impl JiraV3<'_> {
    /// Lists the projects the caller can see. `GET /rest/api/3/project/search`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_projects(&self, options: &V3ProjectQuery) -> Result<OffsetPage<V3Project>> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "project", "search"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a project. `GET /rest/api/3/project/{project}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_project(&self, project: &str) -> Result<V3Project> {
        let segments = ["rest", "api", "3", "project", project];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Creates a project. Takes admin rights. `POST /rest/api/3/project`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_project(&self, project: &CreateProject) -> Result<CreatedProject> {
        let body = serde_json::to_value(project)?;
        let segments = ["rest", "api", "3", "project"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Changes a project, leaving what the request does not set as it is. `PUT
    /// /rest/api/3/project/{project}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_project(&self, project: &str, change: &UpdateProject) -> Result<V3Project> {
        let body = serde_json::to_value(change)?;
        let segments = ["rest", "api", "3", "project", project];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a project and everything in it. `DELETE /rest/api/3/project/{project}`.
    ///
    /// With `enable_undo` the project goes to the recycle bin, where
    /// [`restore_project`](Self::restore_project) can bring it back. Without it,
    /// nothing can.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_project(&self, project: &str, enable_undo: bool) -> Result<()> {
        let query = [("enableUndo", enable_undo.to_string())];
        let segments = ["rest", "api", "3", "project", project];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Archives a project. `POST /rest/api/3/project/{project}/archive`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn archive_project(&self, project: &str) -> Result<()> {
        let segments = ["rest", "api", "3", "project", project, "archive"];
        self.transport
            .apply(TransportRequest::new(
                Method::POST,
                &segments,
                Idempotency::UnsafeWrite,
            ))
            .await
    }

    /// Brings a project back from the archive or the recycle bin. `POST
    /// /rest/api/3/project/{project}/restore`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn restore_project(&self, project: &str) -> Result<V3Project> {
        let segments = ["rest", "api", "3", "project", project, "restore"];
        self.transport
            .store(TransportRequest::new(
                Method::POST,
                &segments,
                Idempotency::UnsafeWrite,
            ))
            .await
    }

    /// Lists the versions of a project. `GET /rest/api/3/project/{project}/version`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_versions(
        &self,
        project: &str,
        options: &V3VersionQuery,
    ) -> Result<OffsetPage<V3Version>> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "project", project, "version"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a version. `GET /rest/api/3/version/{version_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_version(&self, version_id: &str) -> Result<V3Version> {
        let segments = ["rest", "api", "3", "version", version_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Creates a version. `POST /rest/api/3/version`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_version(&self, version: &CreateVersion) -> Result<V3Version> {
        let body = serde_json::to_value(version)?;
        let segments = ["rest", "api", "3", "version"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Changes a version, leaving what the request does not set as it is. `PUT
    /// /rest/api/3/version/{version_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_version(
        &self,
        version_id: &str,
        change: &UpdateVersion,
    ) -> Result<V3Version> {
        let body = serde_json::to_value(change)?;
        let segments = ["rest", "api", "3", "version", version_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a version, and says which version takes over its issues. `POST
    /// /rest/api/3/version/{version_id}/removeAndSwap`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_version(&self, version_id: &str, request: &DeleteVersion) -> Result<()> {
        let body = serde_json::to_value(request)?;
        let segments = ["rest", "api", "3", "version", version_id, "removeAndSwap"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Replaces a version with another one as the fix version of its issues, then
    /// deletes it. `PUT /rest/api/3/version/{version_id}/mergeto/{into_version_id}`.
    ///
    /// Only the fix version moves over. Use [`delete_version`](Self::delete_version) to
    /// say what happens to the affected version as well.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn merge_versions(&self, version_id: &str, into_version_id: &str) -> Result<()> {
        let segments = [
            "rest",
            "api",
            "3",
            "version",
            version_id,
            "mergeto",
            into_version_id,
        ];
        self.transport
            .apply(TransportRequest::new(
                Method::PUT,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Counts the issues that name a version. `GET
    /// /rest/api/3/version/{version_id}/relatedIssueCounts`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn count_version_issues(&self, version_id: &str) -> Result<VersionIssueCounts> {
        let segments = [
            "rest",
            "api",
            "3",
            "version",
            version_id,
            "relatedIssueCounts",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Counts what is left to do in a version. `GET
    /// /rest/api/3/version/{version_id}/unresolvedIssueCount`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn count_version_unresolved(
        &self,
        version_id: &str,
    ) -> Result<VersionUnresolvedCount> {
        let segments = [
            "rest",
            "api",
            "3",
            "version",
            version_id,
            "unresolvedIssueCount",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the components of a project. `GET
    /// /rest/api/3/project/{project}/component`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_components(
        &self,
        project: &str,
        options: &V3ComponentQuery,
    ) -> Result<OffsetPage<V3Component>> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "project", project, "component"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a component. `GET /rest/api/3/component/{component_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_component(&self, component_id: &str) -> Result<V3Component> {
        let segments = ["rest", "api", "3", "component", component_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Creates a component. `POST /rest/api/3/component`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_component(&self, component: &CreateComponent) -> Result<V3Component> {
        let body = serde_json::to_value(component)?;
        let segments = ["rest", "api", "3", "component"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Changes a component, leaving what the request does not set as it is. `PUT
    /// /rest/api/3/component/{component_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_component(
        &self,
        component_id: &str,
        change: &UpdateComponent,
    ) -> Result<V3Component> {
        let body = serde_json::to_value(change)?;
        let segments = ["rest", "api", "3", "component", component_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a component, and names the one that takes over its issues, if any does.
    /// `DELETE /rest/api/3/component/{component_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_component(
        &self,
        component_id: &str,
        move_issues_to: Option<&str>,
    ) -> Result<()> {
        let query = move_issues_to
            .map(|id| ("moveIssuesTo", id))
            .into_iter()
            .collect::<Vec<_>>();
        let segments = ["rest", "api", "3", "component", component_id];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists every field of the site. `GET /rest/api/3/field`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_fields(&self) -> Result<Vec<V3Field>> {
        let segments = ["rest", "api", "3", "field"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Finds fields by name, id or kind. `GET /rest/api/3/field/search`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn search_fields(&self, options: &V3FieldQuery) -> Result<OffsetPage<V3Field>> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "field", "search"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists every issue type the caller can see. `GET /rest/api/3/issuetype`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_issue_types(&self) -> Result<Vec<IssueTypeDetails>> {
        let segments = ["rest", "api", "3", "issuetype"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists every status that is used in an active workflow. `GET /rest/api/3/status`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_statuses(&self) -> Result<Vec<V3Status>> {
        let segments = ["rest", "api", "3", "status"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the site's priorities. `GET /rest/api/3/priority/search`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_priorities(&self, start_at: u64) -> Result<OffsetPage<V3NamedRef>> {
        let query = [("startAt", start_at.to_string())];
        let segments = ["rest", "api", "3", "priority", "search"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the labels in use on the site. `GET /rest/api/3/label`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_labels(&self, start_at: u64) -> Result<OffsetPage<String>> {
        let query = [("startAt", start_at.to_string())];
        let segments = ["rest", "api", "3", "label"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads the caller's own account. `GET /rest/api/3/myself`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_myself(&self) -> Result<V3User> {
        let segments = ["rest", "api", "3", "myself"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads a user by account id. `GET /rest/api/3/user`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_user(&self, account_id: &str) -> Result<V3User> {
        let query = [("accountId", account_id)];
        let segments = ["rest", "api", "3", "user"];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Finds users by name, email address or account id. `GET /rest/api/3/user/search`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn find_users(&self, options: &UserQuery) -> Result<Vec<V3User>> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "user", "search"];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Finds users who can be assigned issues in a project, or one issue. `GET
    /// /rest/api/3/user/assignable/search`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn find_assignable_users(&self, options: &UserQuery) -> Result<Vec<V3User>> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "user", "assignable", "search"];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Reads which of the named permissions the caller has, in a project if one is
    /// given. `GET /rest/api/3/mypermissions`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_my_permissions(
        &self,
        permissions: &[&str],
        project_key: Option<&str>,
    ) -> Result<PermissionSet> {
        let query = {
            let mut query = vec![("permissions", permissions.join(","))];
            query.extend(project_key.map(|key| ("projectKey", key.to_string())));
            query
        };
        let segments = ["rest", "api", "3", "mypermissions"];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Reads the site's version and address. `GET /rest/api/3/serverInfo`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_server_info(&self) -> Result<ServerInfo> {
        let segments = ["rest", "api", "3", "serverInfo"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists saved filters. `GET /rest/api/3/filter/search`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_filters(&self, options: &V3FilterQuery) -> Result<OffsetPage<V3Filter>> {
        let query = options.pairs();
        let segments = ["rest", "api", "3", "filter", "search"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the filters the caller starred. `GET /rest/api/3/filter/favourite`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_favourite_filters(&self) -> Result<Vec<V3Filter>> {
        let segments = ["rest", "api", "3", "filter", "favourite"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads a saved filter. `GET /rest/api/3/filter/{filter_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_filter(&self, filter_id: u64) -> Result<V3Filter> {
        let filter_id = filter_id.to_string();
        let segments = ["rest", "api", "3", "filter", filter_id.as_str()];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Saves a filter. `POST /rest/api/3/filter`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_filter(&self, filter: &SaveFilter) -> Result<V3Filter> {
        let body = serde_json::to_value(filter)?;
        let segments = ["rest", "api", "3", "filter"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Changes a saved filter. `PUT /rest/api/3/filter/{filter_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_filter(&self, filter_id: u64, filter: &SaveFilter) -> Result<V3Filter> {
        let filter_id = filter_id.to_string();
        let body = serde_json::to_value(filter)?;
        let segments = ["rest", "api", "3", "filter", filter_id.as_str()];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a saved filter. `DELETE /rest/api/3/filter/{filter_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_filter(&self, filter_id: u64) -> Result<()> {
        let filter_id = filter_id.to_string();
        let segments = ["rest", "api", "3", "filter", filter_id.as_str()];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Gives a saved filter to another user. `PUT
    /// /rest/api/3/filter/{filter_id}/owner`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn change_filter_owner(&self, filter_id: u64, account_id: &str) -> Result<()> {
        let filter_id = filter_id.to_string();
        let body = json!({ "accountId": account_id });
        let segments = ["rest", "api", "3", "filter", filter_id.as_str(), "owner"];
        self.transport
            .apply(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }
}
