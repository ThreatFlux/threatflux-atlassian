//! What the Jira Software endpoints send and receive.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::rest::{null_as_default, repeats, Page};
use crate::v3::V3Issue;

/// A board.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Board {
    /// Board id.
    pub id: u64,
    /// Board name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `scrum`, `kanban` or `simple`, the last being a team-managed board.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub board_type: Option<String>,
    /// API URL of the board.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// The project or user the board belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<BoardLocation>,
    /// Whether the caller starred the board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favourite: Option<bool>,
    /// Whether the caller can edit the board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_edit: Option<bool>,
    /// Whether only its owner can see the board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_private: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The container a board belongs to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BoardLocation {
    /// Project id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<u64>,
    /// Project key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_key: Option<String>,
    /// Project name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    /// Project type, such as `software`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_type_key: Option<String>,
    /// Account id of the owner, for a board in a user's profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_account_id: Option<String>,
    /// Name to show for the container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Name of the container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How a board is set up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BoardConfiguration {
    /// Board id.
    pub id: u64,
    /// Board name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `scrum`, `kanban` or `simple`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub board_type: Option<String>,
    /// API URL of the configuration.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// The saved filter that decides what is on the board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<Reference>,
    /// The extra JQL of a Kanban board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_query: Option<SubQuery>,
    /// The columns and the statuses they hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_config: Option<ColumnConfig>,
    /// How issues on the board are estimated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimation: Option<Estimation>,
    /// The field that holds the rank.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ranking: Option<Ranking>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A pointer to another resource.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Reference {
    /// Id of the resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// API URL of the resource.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The Kanban sub-filter of a board.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SubQuery {
    /// The JQL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The columns of a board.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ColumnConfig {
    /// The columns, left to right.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub columns: Vec<Column>,
    /// What a column limit counts: `none`, `issueCount` or `issueCountExclSubs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint_type: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One column of a board.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Column {
    /// Column name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The statuses shown in the column.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub statuses: Vec<Reference>,
    /// Lower limit on the column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u64>,
    /// Upper limit on the column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The estimation statistic of a board.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Estimation {
    /// `none`, `issueCount` or `field`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub estimation_type: Option<String>,
    /// The field, when the type is `field`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<EstimationField>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The field a board estimates with.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EstimationField {
    /// Field id, such as `customfield_10002`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_id: Option<String>,
    /// Field name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The ranking setting of a board.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Ranking {
    /// Number of the rank custom field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank_custom_field_id: Option<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A project on a board.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BoardProject {
    /// Project id.
    pub id: String,
    /// Project key.
    pub key: String,
    /// Project name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// API URL of the project.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Project type, such as `software`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_type_key: Option<String>,
    /// Whether the project is team-managed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simplified: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A version of a project on a board.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BoardVersion {
    /// Version id.
    pub id: u64,
    /// Version name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Version description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Id of the project the version belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<u64>,
    /// Whether the version is archived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    /// Whether the version is released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released: Option<bool>,
    /// Release date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
    /// API URL of the version.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A quick filter of a board.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct QuickFilter {
    /// Quick filter id.
    pub id: u64,
    /// Board id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_id: Option<u64>,
    /// Quick filter name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The JQL it applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jql: Option<String>,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Position among the board's quick filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A sprint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Sprint {
    /// Sprint id.
    pub id: u64,
    /// Sprint name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `future`, `active` or `closed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Sprint goal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    /// Start, ISO 8601. Absent on a sprint that was never scheduled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    /// Planned end, ISO 8601.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<String>,
    /// When the sprint was closed, ISO 8601.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete_date: Option<String>,
    /// When the sprint was created, ISO 8601.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_date: Option<String>,
    /// The board the sprint was created on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_board_id: Option<u64>,
    /// API URL of the sprint.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// An epic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Epic {
    /// Issue id of the epic.
    pub id: u64,
    /// Issue key of the epic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Epic name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Issue summary of the epic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Whether the epic is marked done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub done: Option<bool>,
    /// The epic's colour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<EpicColor>,
    /// API URL of the epic.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The colour of an epic.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EpicColor {
    /// `color_1` to `color_14`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One page of the issues on a board, in a backlog, a sprint or an epic.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BoardIssuePage {
    /// The issues.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub issues: Vec<V3Issue>,
    /// Token of the next page. Absent on the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
    /// Whether this is the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_last: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl Page for BoardIssuePage {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        repeats(
            self.next_page_token.as_deref(),
            sent("nextPageToken").as_deref(),
        )
    }
}

/// An estimate of how many issues match.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IssueCount {
    /// The estimate.
    pub count: u64,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The estimate of an issue on one board.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IssueEstimation {
    /// Id of the field that holds the estimate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_id: Option<String>,
    /// The estimate. A number for most fields, text for time tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What came of ranking issues.
#[must_use = "Jira can refuse to rank some of the issues"]
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct RankOutcome {
    /// What came of each issue. Empty if all of them were ranked, because Jira then
    /// answers with nothing.
    #[serde(default, deserialize_with = "null_as_default")]
    pub entries: Vec<RankedIssue>,
}

impl RankOutcome {
    /// The issues that Jira did not rank.
    pub fn refused(&self) -> impl Iterator<Item = &RankedIssue> {
        self.entries.iter().filter(|entry| {
            !entry
                .status
                .is_some_and(|status| (200..300).contains(&status))
        })
    }
}

/// What came of ranking one issue.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RankedIssue {
    /// Id of the issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_id: Option<u64>,
    /// Key of the issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_key: Option<String>,
    /// The HTTP status for this issue alone, 200 if it was ranked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Why it was not ranked.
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

/// Which boards to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BoardQuery {
    /// Text the board name contains.
    pub name: Option<String>,
    /// `scrum`, `kanban` or `simple`.
    pub board_type: Option<String>,
    /// Boards relevant to one project.
    pub project_key_or_id: Option<String>,
    /// Boards built on one saved filter.
    pub filter_id: Option<u64>,
    /// Append private boards.
    pub include_private: Option<bool>,
    /// `name`, or `-name` for descending.
    pub order_by: Option<String>,
    /// `admins` and `permissions`.
    pub expand: Vec<String>,
    /// Offset of the first board.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl BoardQuery {
    /// Options that send no parameter.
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

    /// Sets [`board_type`](Self::board_type).
    #[must_use]
    pub fn with_board_type(mut self, board_type: impl Into<String>) -> Self {
        self.board_type = Some(board_type.into());
        self
    }

    /// Sets [`project_key_or_id`](Self::project_key_or_id).
    #[must_use]
    pub fn with_project_key_or_id(mut self, project_key_or_id: impl Into<String>) -> Self {
        self.project_key_or_id = Some(project_key_or_id.into());
        self
    }

    /// Sets [`filter_id`](Self::filter_id).
    #[must_use]
    pub const fn with_filter_id(mut self, filter_id: u64) -> Self {
        self.filter_id = Some(filter_id);
        self
    }

    /// Sets [`include_private`](Self::include_private).
    #[must_use]
    pub const fn with_include_private(mut self, include_private: bool) -> Self {
        self.include_private = Some(include_private);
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
        if let Some(value) = &self.name {
            pairs.push(("name", value.clone()));
        }
        if let Some(value) = &self.board_type {
            pairs.push(("type", value.clone()));
        }
        if let Some(value) = &self.project_key_or_id {
            pairs.push(("projectKeyOrId", value.clone()));
        }
        if let Some(value) = self.filter_id {
            pairs.push(("filterId", value.to_string()));
        }
        if let Some(value) = self.include_private {
            pairs.push(("includePrivate", value.to_string()));
        }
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

/// Which sprints of a board to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SprintQuery {
    /// Any of `future`, `active` and `closed`.
    pub state: Vec<String>,
    /// Offset of the first sprint.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl SprintQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`state`](Self::state).
    #[must_use]
    pub fn with_state(mut self, state: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.state = state.into_iter().map(Into::into).collect();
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
        if !self.state.is_empty() {
            pairs.push(("state", self.state.join(",")));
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

/// Which epics of a board to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EpicQuery {
    /// Only epics that are done, or only ones that are not.
    pub done: Option<bool>,
    /// Offset of the first epic.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl EpicQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`done`](Self::done).
    #[must_use]
    pub const fn with_done(mut self, done: bool) -> Self {
        self.done = Some(done);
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
        if let Some(value) = self.done {
            pairs.push(("done", value.to_string()));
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

/// Which versions of a board to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VersionQuery {
    /// Only released versions, or only unreleased ones.
    pub released: Option<bool>,
    /// Offset of the first version.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl VersionQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`released`](Self::released).
    #[must_use]
    pub const fn with_released(mut self, released: bool) -> Self {
        self.released = Some(released);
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
        if let Some(value) = self.released {
            pairs.push(("released", value.to_string()));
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

/// Which page of a list to read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OffsetQuery {
    /// Offset of the first item.
    pub start_at: Option<u64>,
    /// Page size.
    pub max_results: Option<u32>,
}

impl OffsetQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
        if let Some(value) = self.start_at {
            pairs.push(("startAt", value.to_string()));
        }
        if let Some(value) = self.max_results {
            pairs.push(("maxResults", value.to_string()));
        }
        pairs
    }
}

/// Which issues to read, and how much of each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BoardIssueQuery {
    /// JQL that narrows the list further.
    pub jql: Option<String>,
    /// Whether Jira checks the JQL. It does by default.
    pub validate_query: Option<bool>,
    /// Fields to return. Every navigable and Jira Software field by default.
    pub fields: Vec<String>,
    /// Extra detail, such as `changelog` or `renderedFields`.
    pub expand: Vec<String>,
    /// Up to 50 issue ids to read with strong consistency, so an issue changed a moment
    /// ago is up to date. Send the same ids with every page.
    pub reconcile_issues: Vec<u64>,
    /// Token of the page to read, from [`BoardIssuePage::next_page_token`].
    pub next_page_token: Option<String>,
    /// Page size. Jira can serve fewer.
    pub max_results: Option<u32>,
}

impl BoardIssueQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`jql`](Self::jql).
    #[must_use]
    pub fn with_jql(mut self, jql: impl Into<String>) -> Self {
        self.jql = Some(jql.into());
        self
    }

    /// Sets [`validate_query`](Self::validate_query).
    #[must_use]
    pub const fn with_validate_query(mut self, validate_query: bool) -> Self {
        self.validate_query = Some(validate_query);
        self
    }

    /// Sets [`fields`](Self::fields).
    #[must_use]
    pub fn with_fields(mut self, fields: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.fields = fields.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`reconcile_issues`](Self::reconcile_issues).
    #[must_use]
    pub fn with_reconcile_issues(
        mut self,
        reconcile_issues: impl IntoIterator<Item = u64>,
    ) -> Self {
        self.reconcile_issues = reconcile_issues.into_iter().collect();
        self
    }

    /// Sets [`next_page_token`](Self::next_page_token).
    #[must_use]
    pub fn with_next_page_token(mut self, next_page_token: impl Into<String>) -> Self {
        self.next_page_token = Some(next_page_token.into());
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
        if let Some(value) = &self.jql {
            pairs.push(("jql", value.clone()));
        }
        if let Some(value) = self.validate_query {
            pairs.push(("validateQuery", value.to_string()));
        }
        if !self.fields.is_empty() {
            pairs.push(("fields", self.fields.join(",")));
        }
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
        }
        pairs.extend(
            self.reconcile_issues
                .iter()
                .map(|value| ("reconcileIssues", value.to_string())),
        );
        if let Some(value) = &self.next_page_token {
            pairs.push(("nextPageToken", value.clone()));
        }
        if let Some(value) = self.max_results {
            pairs.push(("maxResults", value.to_string()));
        }
        pairs
    }
}

/// A new board.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateBoard {
    /// Board name, under 255 characters.
    pub name: String,
    /// `scrum` or `kanban`.
    #[serde(rename = "type")]
    pub board_type: String,
    /// The saved filter that decides what is on the board. Rank only works if its JQL
    /// orders by Rank.
    pub filter_id: u64,
    /// Where the board lives. The caller's profile by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<CreateBoardLocation>,
}

impl CreateBoard {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(name: impl Into<String>, board_type: impl Into<String>, filter_id: u64) -> Self {
        Self {
            name: name.into(),
            board_type: board_type.into(),
            filter_id,
            location: None,
        }
    }

    /// Sets [`location`](Self::location).
    #[must_use]
    pub fn with_location(mut self, location: CreateBoardLocation) -> Self {
        self.location = Some(location);
        self
    }
}

/// Where a new board lives.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateBoardLocation {
    /// `project` or `user`.
    #[serde(rename = "type")]
    pub location_type: String,
    /// The project, for a `project` location only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_key_or_id: Option<String>,
}

impl CreateBoardLocation {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(location_type: impl Into<String>) -> Self {
        Self {
            location_type: location_type.into(),
            project_key_or_id: None,
        }
    }

    /// Sets [`project_key_or_id`](Self::project_key_or_id).
    #[must_use]
    pub fn with_project_key_or_id(mut self, project_key_or_id: impl Into<String>) -> Self {
        self.project_key_or_id = Some(project_key_or_id.into());
        self
    }
}

/// A new sprint, which starts out in the `future` state.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateSprint {
    /// Sprint name.
    pub name: String,
    /// The board to create the sprint on.
    pub origin_board_id: u64,
    /// Start, ISO 8601.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    /// End, ISO 8601.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_date: Option<String>,
    /// Sprint goal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
}

impl CreateSprint {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(name: impl Into<String>, origin_board_id: u64) -> Self {
        Self {
            name: name.into(),
            origin_board_id,
            start_date: None,
            end_date: None,
            goal: None,
        }
    }

    /// Sets [`start_date`](Self::start_date).
    #[must_use]
    pub fn with_start_date(mut self, start_date: impl Into<String>) -> Self {
        self.start_date = Some(start_date.into());
        self
    }

    /// Sets [`end_date`](Self::end_date).
    #[must_use]
    pub fn with_end_date(mut self, end_date: impl Into<String>) -> Self {
        self.end_date = Some(end_date.into());
        self
    }

    /// Sets [`goal`](Self::goal).
    #[must_use]
    pub fn with_goal(mut self, goal: impl Into<String>) -> Self {
        self.goal = Some(goal.into());
        self
    }
}

/// A change to a sprint.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateSprint {
    /// Sprint name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Sprint goal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    /// `active` starts a future sprint, which needs both dates. `closed` completes an
    /// active one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Start, ISO 8601.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    /// End, ISO 8601.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_date: Option<String>,
}

impl UpdateSprint {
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

    /// Sets [`goal`](Self::goal).
    #[must_use]
    pub fn with_goal(mut self, goal: impl Into<String>) -> Self {
        self.goal = Some(goal.into());
        self
    }

    /// Sets [`state`](Self::state).
    #[must_use]
    pub fn with_state(mut self, state: impl Into<String>) -> Self {
        self.state = Some(state.into());
        self
    }

    /// Sets [`start_date`](Self::start_date).
    #[must_use]
    pub fn with_start_date(mut self, start_date: impl Into<String>) -> Self {
        self.start_date = Some(start_date.into());
        self
    }

    /// Sets [`end_date`](Self::end_date).
    #[must_use]
    pub fn with_end_date(mut self, end_date: impl Into<String>) -> Self {
        self.end_date = Some(end_date.into());
        self
    }
}

/// A change to an epic.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateEpic {
    /// Epic name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Issue summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Colour.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<EpicColor>,
    /// Whether the epic is done.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub done: Option<bool>,
}

impl UpdateEpic {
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

    /// Sets [`summary`](Self::summary).
    #[must_use]
    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }

    /// Sets [`color`](Self::color).
    #[must_use]
    pub fn with_color(mut self, color: EpicColor) -> Self {
        self.color = Some(color);
        self
    }

    /// Sets [`done`](Self::done).
    #[must_use]
    pub const fn with_done(mut self, done: bool) -> Self {
        self.done = Some(done);
        self
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn each_list_sends_its_own_filters() {
        let owned = |pairs: &[(&'static str, &str)]| {
            pairs
                .iter()
                .map(|(name, value)| (*name, (*value).to_string()))
                .collect::<Vec<_>>()
        };
        let paging = [("startAt", "20"), ("maxResults", "10")];
        assert_eq!(
            SprintQuery::new()
                .with_state(["active", "future"])
                .with_start_at(20)
                .with_max_results(10)
                .pairs(),
            owned(&[&[("state", "active,future")], &paging[..]].concat())
        );
        assert_eq!(
            EpicQuery::new()
                .with_done(true)
                .with_start_at(20)
                .with_max_results(10)
                .pairs(),
            owned(&[&[("done", "true")], &paging[..]].concat())
        );
        assert_eq!(
            VersionQuery::new()
                .with_released(false)
                .with_start_at(20)
                .with_max_results(10)
                .pairs(),
            owned(&[&[("released", "false")], &paging[..]].concat())
        );
        assert_eq!(
            OffsetQuery::new()
                .with_start_at(20)
                .with_max_results(10)
                .pairs(),
            owned(&paging)
        );
    }

    #[test]
    fn a_sprint_or_epic_update_sends_only_what_changes() {
        let sprint = UpdateSprint::new()
            .with_name("Sprint 2")
            .with_goal("ship")
            .with_state("active")
            .with_start_date("2026-01-05T09:00:00.000Z")
            .with_end_date("2026-01-19T09:00:00.000Z");
        assert_eq!(
            serde_json::to_value(&sprint).unwrap(),
            json!({
                "name": "Sprint 2", "goal": "ship", "state": "active",
                "startDate": "2026-01-05T09:00:00.000Z",
                "endDate": "2026-01-19T09:00:00.000Z",
            })
        );
        assert_eq!(
            serde_json::to_value(UpdateSprint::new()).unwrap(),
            json!({})
        );

        let epic = UpdateEpic::new()
            .with_name("Search")
            .with_summary("New search");
        assert_eq!(
            serde_json::to_value(&epic).unwrap(),
            json!({"name": "Search", "summary": "New search"})
        );
    }
}
