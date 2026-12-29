//! Data structures for Jira API objects
//!
//! This module contains the focused Jira issue, project, user, and field models used
//! by the implemented client methods.

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

/// Jira issue representation
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct JiraIssue {
    /// Issue key (e.g., "PROJ-123")
    pub key: String,
    /// Issue ID (numeric)
    pub id: String,
    /// Issue fields modeled by this crate
    pub fields: IssueFields,
    /// Self URL for the issue
    #[serde(rename = "self")]
    pub self_url: Option<String>,
}

/// Issue fields modeled by this crate.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct IssueFields {
    /// Issue summary/title
    pub summary: String,
    /// Issue description
    pub description: Option<String>,
    /// Issue type information
    #[serde(rename = "issuetype")]
    pub issue_type: IssueType,
    /// Issue status
    pub status: IssueStatus,
    /// Issue priority
    pub priority: Option<IssuePriority>,
    /// Assignee information
    pub assignee: Option<JiraUser>,
    /// Reporter information
    pub reporter: Option<JiraUser>,
    /// Project information
    pub project: Project,
    /// Creation timestamp (ISO 8601 format)
    pub created: Option<String>,
    /// Last updated timestamp (ISO 8601 format)
    pub updated: Option<String>,
    /// Resolution timestamp (ISO 8601 format)
    #[serde(rename = "resolutiondate")]
    pub resolution_date: Option<String>,
    /// Issue labels
    #[serde(default)]
    pub labels: Vec<String>,
    /// Components. Empty for a project type that has none.
    #[serde(default)]
    pub components: Vec<Component>,
    /// Parent issue, for a subtask or a child of an epic.
    ///
    /// Jira nests a *summary* of the parent here rather than the whole issue:
    /// its id, key, summary, status, priority and issue type, and nothing else.
    /// The members it does not send read back empty. The one exception is
    /// [`project.key`](Project::key), which is taken from the parent's own issue
    /// key. Fetch the parent by its key for anything more.
    #[serde(default, deserialize_with = "deserialize_parent")]
    pub parent: Option<Box<JiraIssue>>,
    /// Custom fields (using `HashMap` for flexibility)
    #[serde(flatten)]
    pub custom_fields: HashMap<String, serde_json::Value>,
}

/// The parent issue as Jira nests it inside a child's `fields`.
///
/// Every member is optional because the object is a summary: a parent carries no
/// `project`, `labels` or `components`, which [`IssueFields`] requires of an issue
/// read in its own right.
#[derive(Deserialize)]
struct NestedParent {
    #[serde(default)]
    key: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    fields: NestedParentFields,
    #[serde(rename = "self")]
    self_url: Option<String>,
}

/// The `fields` of a [`NestedParent`].
#[derive(Default, Deserialize)]
struct NestedParentFields {
    summary: Option<String>,
    description: Option<String>,
    #[serde(rename = "issuetype")]
    issue_type: Option<IssueType>,
    status: Option<IssueStatus>,
    priority: Option<IssuePriority>,
    assignee: Option<JiraUser>,
    reporter: Option<JiraUser>,
    project: Option<Project>,
    created: Option<String>,
    updated: Option<String>,
    #[serde(rename = "resolutiondate")]
    resolution_date: Option<String>,
    labels: Option<Vec<String>>,
    components: Option<Vec<Component>>,
    #[serde(default, deserialize_with = "deserialize_parent")]
    parent: Option<Box<JiraIssue>>,
    #[serde(flatten)]
    custom_fields: HashMap<String, serde_json::Value>,
}

impl From<NestedParent> for JiraIssue {
    fn from(parent: NestedParent) -> Self {
        // A parent can live in another project than its child, so the child's own
        // project says nothing about it. The part of an issue key before its last
        // hyphen is always the project key.
        let project_key = parent
            .key
            .rsplit_once('-')
            .map(|(project, _)| project.to_owned())
            .unwrap_or_default();
        let fields = parent.fields;

        Self {
            key: parent.key,
            id: parent.id,
            self_url: parent.self_url,
            fields: IssueFields {
                summary: fields.summary.unwrap_or_default(),
                description: fields.description,
                issue_type: fields.issue_type.unwrap_or_else(|| IssueType {
                    id: String::new(),
                    name: String::new(),
                    description: None,
                    icon_url: None,
                    subtask: false,
                }),
                status: fields.status.unwrap_or_else(|| IssueStatus {
                    id: String::new(),
                    name: String::new(),
                    description: None,
                    category: None,
                }),
                priority: fields.priority,
                assignee: fields.assignee,
                reporter: fields.reporter,
                project: fields.project.unwrap_or_else(|| Project {
                    id: String::new(),
                    key: project_key,
                    name: String::new(),
                    description: None,
                    project_type_key: None,
                    avatar_urls: None,
                }),
                created: fields.created,
                updated: fields.updated,
                resolution_date: fields.resolution_date,
                labels: fields.labels.unwrap_or_default(),
                components: fields.components.unwrap_or_default(),
                parent: fields.parent,
                custom_fields: fields.custom_fields,
            },
        }
    }
}

/// Reads the summary Jira nests as a parent into the crate's own issue type.
fn deserialize_parent<'de, D>(deserializer: D) -> Result<Option<Box<JiraIssue>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<NestedParent>::deserialize(deserializer)?
        .map(JiraIssue::from)
        .map(Box::new))
}

/// Issue type information
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct IssueType {
    /// Issue type ID
    pub id: String,
    /// Issue type name (e.g., "Task", "Bug", "Epic")
    pub name: String,
    /// Issue type description
    pub description: Option<String>,
    /// Icon URL
    #[serde(rename = "iconUrl")]
    pub icon_url: Option<String>,
    /// Whether this is a subtask type
    pub subtask: bool,
}

/// Issue status information
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct IssueStatus {
    /// Status ID
    pub id: String,
    /// Status name (e.g., "To Do", "In Progress", "Done")
    pub name: String,
    /// Status description
    pub description: Option<String>,
    /// Status category
    ///
    /// Jira calls this member `statusCategory`, and that is the name read from a
    /// response. It is still serialized as `category`, the name earlier releases
    /// of this crate wrote.
    #[serde(default, alias = "statusCategory")]
    pub category: Option<StatusCategory>,
}

/// Status category information
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct StatusCategory {
    /// Category ID
    #[serde(default)]
    pub id: i32,
    /// Category key (e.g., "new", "indeterminate", "done")
    #[serde(default)]
    pub key: String,
    /// Category name. Jira documents replies that leave it out, and it is empty
    /// for those.
    #[serde(default)]
    pub name: String,
    /// Color name for UI
    #[serde(rename = "colorName", default)]
    pub color_name: String,
}

/// Issue priority information
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct IssuePriority {
    /// Priority ID
    pub id: String,
    /// Priority name (e.g., "High", "Medium", "Low")
    pub name: String,
    /// Priority description
    pub description: Option<String>,
    /// Icon URL
    #[serde(rename = "iconUrl")]
    pub icon_url: Option<String>,
}

/// Jira user information
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct JiraUser {
    /// Account ID (for cloud instances)
    #[serde(rename = "accountId")]
    pub account_id: Option<String>,
    /// Username (for server instances)
    pub name: Option<String>,
    /// Display name
    #[serde(rename = "displayName")]
    pub display_name: Option<String>,
    /// Email address
    #[serde(rename = "emailAddress")]
    pub email_address: Option<String>,
    /// Avatar URLs
    #[serde(rename = "avatarUrls")]
    pub avatar_urls: Option<HashMap<String, String>>,
    /// Whether the user is active
    pub active: Option<bool>,
}

/// Project information
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct Project {
    /// Project ID
    pub id: String,
    /// Project key (e.g., "PROJ")
    pub key: String,
    /// Project name
    pub name: String,
    /// Project description
    pub description: Option<String>,
    /// Project type key
    #[serde(rename = "projectTypeKey")]
    pub project_type_key: Option<String>,
    /// Avatar URLs
    #[serde(rename = "avatarUrls")]
    pub avatar_urls: Option<HashMap<String, String>>,
}

/// Component information
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct Component {
    /// Component ID
    pub id: String,
    /// Component name
    pub name: String,
    /// Component description
    pub description: Option<String>,
}

/// Request structure for creating new issues
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateIssueRequest {
    /// Issue fields to set
    pub fields: CreateIssueFields,
}

/// Fields for creating a new issue
///
/// Every optional field is omitted from the request body when it is `None`
/// rather than sent as an explicit `null`. The two forms are not
/// interchangeable to Jira: `"parent": null` on an issue type that is not a
/// subtask is rejected outright, and a `null` for a field the project's create
/// screen does not expose fails the same way. Deserialization is unaffected --
/// an absent optional still reads back as `None`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateIssueFields {
    /// Project key or ID
    pub project: ProjectReference,
    /// Issue summary
    pub summary: String,
    /// Issue type
    #[serde(rename = "issuetype")]
    pub issue_type: IssueTypeReference,
    /// Issue description (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Assignee (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<UserReference>,
    /// Priority (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<PriorityReference>,
    /// Labels (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    /// Components (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub components: Option<Vec<ComponentReference>>,
    /// Parent issue for subtasks (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<IssueReference>,
    /// Custom fields
    ///
    /// Flattened, so an empty map already contributes nothing to the body and
    /// needs no `skip_serializing_if` of its own.
    #[serde(flatten)]
    pub custom_fields: HashMap<String, serde_json::Value>,
}

/// Request structure for updating issues
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpdateIssueRequest {
    /// Fields to update
    pub fields: HashMap<String, serde_json::Value>,
}

/// Response wrapper for listing available transitions on an issue
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct IssueTransitionsResponse {
    /// Collection of transitions that can be applied to the issue
    pub transitions: Vec<IssueTransition>,
}

/// Jira workflow transition metadata
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct IssueTransition {
    /// Unique identifier for the transition (required when executing it)
    pub id: String,
    /// Human readable name (e.g., "Start Progress", "Done")
    pub name: String,
    /// Destination status once the transition is applied
    pub to: IssueStatus,
    /// Whether a transition screen is displayed
    #[serde(rename = "hasScreen", default)]
    pub has_screen: Option<bool>,
    /// Whether the transition is global (available from any status)
    #[serde(rename = "isGlobal", default)]
    pub is_global: Option<bool>,
    /// Whether this transition is the initial workflow step
    #[serde(rename = "isInitial", default)]
    pub is_initial: Option<bool>,
    /// Additional metadata fields, when present
    #[serde(default)]
    pub fields: Option<HashMap<String, serde_json::Value>>,
    /// API URL for the transition resource
    #[serde(rename = "self", default)]
    pub self_url: Option<String>,
}

/// Reference to a project (by key or ID)
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ProjectReference {
    /// Project key (preferred)
    pub key: Option<String>,
    /// Project ID
    pub id: Option<String>,
}

/// Reference to an issue type
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct IssueTypeReference {
    /// Issue type name (preferred)
    pub name: Option<String>,
    /// Issue type ID
    pub id: Option<String>,
}

/// Reference to a user
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct UserReference {
    /// Account ID (for cloud)
    #[serde(rename = "accountId")]
    pub account_id: Option<String>,
    /// Username (for server)
    pub name: Option<String>,
}

/// Reference to a priority
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct PriorityReference {
    /// Priority name
    pub name: Option<String>,
    /// Priority ID
    pub id: Option<String>,
}

/// Reference to a component
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ComponentReference {
    /// Component name
    pub name: Option<String>,
    /// Component ID
    pub id: Option<String>,
}

/// Reference to an issue
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct IssueReference {
    /// Issue key
    pub key: Option<String>,
    /// Issue ID
    pub id: Option<String>,
}

/// Custom field value wrapper for complex fields
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct CustomFieldValue {
    /// Field value (for select/option fields)
    pub value: Option<String>,
    /// Field ID (for nested objects)
    pub id: Option<String>,
}

/// Search result wrapper for issue queries
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IssueSearchResult {
    /// Total number of issues found
    pub total: u32,
    /// Index of first result
    #[serde(rename = "startAt")]
    pub start_at: u32,
    /// Maximum number of results returned
    #[serde(rename = "maxResults")]
    pub max_results: u32,
    /// List of issues
    pub issues: Vec<JiraIssue>,
}

/// Jira field metadata for introspection
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JiraField {
    /// Field ID
    pub id: String,
    /// Field name
    pub name: String,
    /// Whether the field is custom
    pub custom: bool,
    /// Field schema information
    pub schema: Option<FieldSchema>,
}

/// Field schema information
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FieldSchema {
    /// Field type (e.g., "string", "number", "array")
    #[serde(rename = "type")]
    pub field_type: String,
    /// Field system type
    pub system: Option<String>,
    /// Items type for array fields
    pub items: Option<String>,
}

impl ProjectReference {
    /// Create a project reference by key
    pub fn by_key(key: impl Into<String>) -> Self {
        Self {
            key: Some(key.into()),
            id: None,
        }
    }

    /// Create a project reference by ID
    pub fn by_id(id: impl Into<String>) -> Self {
        Self {
            key: None,
            id: Some(id.into()),
        }
    }
}

impl IssueTypeReference {
    /// Create an issue type reference by name
    pub fn by_name(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            id: None,
        }
    }

    /// Create an issue type reference by ID
    pub fn by_id(id: impl Into<String>) -> Self {
        Self {
            name: None,
            id: Some(id.into()),
        }
    }
}

impl UserReference {
    /// Create a user reference by account ID (cloud)
    pub fn by_account_id(account_id: impl Into<String>) -> Self {
        Self {
            account_id: Some(account_id.into()),
            name: None,
        }
    }

    /// Create a user reference by username (server)
    pub fn by_name(name: impl Into<String>) -> Self {
        Self {
            account_id: None,
            name: Some(name.into()),
        }
    }
}

impl IssueReference {
    /// Create an issue reference by key
    pub fn by_key(key: impl Into<String>) -> Self {
        Self {
            key: Some(key.into()),
            id: None,
        }
    }

    /// Create an issue reference by ID
    pub fn by_id(id: impl Into<String>) -> Self {
        Self {
            key: None,
            id: Some(id.into()),
        }
    }
}

impl CustomFieldValue {
    /// Create a custom field value
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: Some(value.into()),
            id: None,
        }
    }

    /// Create a custom field value with ID
    pub fn with_id(id: impl Into<String>) -> Self {
        Self {
            value: None,
            id: Some(id.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_project_reference() {
        let proj_by_key = ProjectReference::by_key("TEST");
        assert_eq!(proj_by_key.key, Some("TEST".to_string()));
        assert_eq!(proj_by_key.id, None);

        let proj_by_id = ProjectReference::by_id("12345");
        assert_eq!(proj_by_id.id, Some("12345".to_string()));
        assert_eq!(proj_by_id.key, None);
    }

    #[test]
    fn test_issue_type_reference() {
        let issue_type = IssueTypeReference::by_name("Bug");
        assert_eq!(issue_type.name, Some("Bug".to_string()));
        assert_eq!(issue_type.id, None);
    }

    #[test]
    fn test_user_reference() {
        let user_cloud = UserReference::by_account_id("account123");
        assert_eq!(user_cloud.account_id, Some("account123".to_string()));
        assert_eq!(user_cloud.name, None);

        let user_server = UserReference::by_name("jdoe");
        assert_eq!(user_server.name, Some("jdoe".to_string()));
        assert_eq!(user_server.account_id, None);
    }

    #[test]
    fn test_custom_field_value() {
        let field_value = CustomFieldValue::new("Test Value");
        assert_eq!(field_value.value, Some("Test Value".to_string()));

        let field_with_id = CustomFieldValue::with_id("option123");
        assert_eq!(field_with_id.id, Some("option123".to_string()));
    }

    #[test]
    fn create_issue_fields_omit_absent_optionals() {
        let fields = CreateIssueFields {
            project: ProjectReference::by_key("TEST"),
            summary: "Summary".to_string(),
            issue_type: IssueTypeReference::by_name("Task"),
            description: None,
            assignee: None,
            priority: None,
            labels: None,
            components: None,
            parent: None,
            custom_fields: HashMap::new(),
        };

        // `"parent": null` is rejected by Jira on any issue type that is not a
        // subtask, so an absent optional has to be absent from the body rather
        // than an explicit null. The nested references still spell their own
        // unset members as `null`; narrowing those is a separate change.
        assert_eq!(
            serde_json::to_value(&fields).expect("serializes"),
            serde_json::json!({
                "project": {"key": "TEST", "id": null},
                "summary": "Summary",
                "issuetype": {"name": "Task", "id": null}
            })
        );
    }

    #[test]
    fn create_issue_fields_still_read_back_from_a_body_without_them() {
        // `skip_serializing_if` is a write-side change only: a body missing every
        // optional still deserializes, with each one landing on `None`.
        let fields: CreateIssueFields = serde_json::from_value(serde_json::json!({
            "project": {"key": "TEST"},
            "summary": "Summary",
            "issuetype": {"name": "Task"}
        }))
        .expect("deserializes");

        assert_eq!(fields.summary, "Summary");
        assert_eq!(fields.description, None);
        assert_eq!(fields.parent, None);
        assert_eq!(fields.labels, None);
        assert!(fields.custom_fields.is_empty());
    }

    #[test]
    fn create_issue_fields_keep_the_optionals_that_are_set() {
        let fields = CreateIssueFields {
            project: ProjectReference::by_key("TEST"),
            summary: "Summary".to_string(),
            issue_type: IssueTypeReference::by_name("Sub-task"),
            description: Some("body".to_string()),
            assignee: None,
            priority: None,
            labels: Some(vec!["dedupe-abc".to_string()]),
            components: None,
            parent: Some(IssueReference::by_key("TEST-1")),
            custom_fields: HashMap::from([(
                "customfield_10010".to_string(),
                serde_json::json!("value"),
            )]),
        };

        let body = serde_json::to_value(&fields).expect("serializes");
        assert_eq!(body["description"], serde_json::json!("body"));
        assert_eq!(body["labels"], serde_json::json!(["dedupe-abc"]));
        assert_eq!(
            body["parent"],
            serde_json::json!({"key": "TEST-1", "id": null})
        );
        assert_eq!(body["customfield_10010"], serde_json::json!("value"));
        assert!(
            body.get("assignee").is_none() && body.get("components").is_none(),
            "an unset optional must not appear at all: {body}"
        );
    }

    /// The `parent` object in the shape Jira nests it: a summary with no project,
    /// labels or components.
    fn nested_parent() -> serde_json::Value {
        serde_json::json!({
            "id": "10010",
            "key": "KAN-10",
            "self": "https://company.atlassian.net/rest/api/2/issue/10010",
            "fields": {
                "summary": "Rotate credentials",
                "status": {
                    "self": "https://company.atlassian.net/rest/api/2/status/3",
                    "description": "Being worked on",
                    "iconUrl": "https://company.atlassian.net/images/inprogress.png",
                    "name": "In Progress",
                    "id": "3",
                    "statusCategory": {
                        "self": "https://company.atlassian.net/rest/api/2/statuscategory/4",
                        "id": 4,
                        "key": "indeterminate",
                        "colorName": "yellow",
                        "name": "In Progress"
                    }
                },
                "priority": {
                    "self": "https://company.atlassian.net/rest/api/2/priority/3",
                    "iconUrl": "https://company.atlassian.net/images/medium.svg",
                    "name": "Medium",
                    "id": "3"
                },
                "issuetype": {
                    "self": "https://company.atlassian.net/rest/api/2/issuetype/10000",
                    "id": "10000",
                    "description": "A big user story",
                    "iconUrl": "https://company.atlassian.net/images/epic.svg",
                    "name": "Epic",
                    "subtask": false,
                    "hierarchyLevel": 1
                }
            }
        })
    }

    fn issue_with_parent(parent: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "id": "10011",
            "key": "OPS-11",
            "fields": {
                "summary": "Rotate the CI token",
                "issuetype": {"id": "10001", "name": "Task", "subtask": false},
                "status": {"id": "1", "name": "To Do"},
                "project": {"id": "10001", "key": "OPS", "name": "Operations"},
                "labels": [],
                "components": [],
                "parent": parent
            }
        })
    }

    #[test]
    fn an_issue_with_a_parent_parses() {
        let issue: JiraIssue = serde_json::from_value(issue_with_parent(&nested_parent()))
            .expect("a child issue parses");

        let parent = issue.fields.parent.expect("the parent is read");
        assert_eq!(parent.key, "KAN-10");
        assert_eq!(parent.id, "10010");
        assert_eq!(parent.fields.summary, "Rotate credentials");
        assert_eq!(parent.fields.issue_type.name, "Epic");
        assert_eq!(parent.fields.priority.expect("priority").name, "Medium");
        // From the parent's own key and not from the child, which lives elsewhere.
        assert_eq!(parent.fields.project.key, "KAN");
        assert_eq!(parent.fields.project.name, "");
        assert_eq!(parent.fields.labels, [] as [String; 0]);
    }

    #[test]
    fn a_parsed_parent_survives_its_own_serialized_form() {
        let issue: JiraIssue =
            serde_json::from_value(issue_with_parent(&nested_parent())).expect("parses");
        let again: JiraIssue =
            serde_json::from_value(serde_json::to_value(&issue).expect("serializes"))
                .expect("parses again");

        assert_eq!(again, issue);
    }

    #[test]
    fn an_absent_null_or_bare_parent_is_not_an_error() {
        let mut body = issue_with_parent(&serde_json::Value::Null);
        let issue: JiraIssue = serde_json::from_value(body.clone()).expect("null parses");
        assert_eq!(issue.fields.parent, None);

        body["fields"]
            .as_object_mut()
            .expect("an object")
            .remove("parent");
        let issue: JiraIssue = serde_json::from_value(body).expect("absent parses");
        assert_eq!(issue.fields.parent, None);

        let issue: JiraIssue = serde_json::from_value(issue_with_parent(&serde_json::json!({
            "id": "10010",
            "key": "KAN-10"
        })))
        .expect("a parent without fields parses");
        assert_eq!(issue.fields.parent.expect("parent").key, "KAN-10");
    }

    #[test]
    fn a_status_category_is_read_under_jiras_own_name() {
        let status: IssueStatus = serde_json::from_value(serde_json::json!({
            "id": "5",
            "name": "Closed",
            "statusCategory": {"id": 9, "key": "completed", "colorName": "green"}
        }))
        .expect("a category without a name parses");
        let category = status.category.expect("the category is read");
        assert_eq!(category.key, "completed");
        assert_eq!(category.name, "");

        let old_form: IssueStatus = serde_json::from_value(serde_json::json!({
            "id": "1",
            "name": "To Do",
            "category": {"id": 2, "key": "new", "name": "To Do", "colorName": "blue-gray"}
        }))
        .expect("the name this crate writes still parses");
        assert_eq!(old_form.category.expect("category").id, 2);
    }

    #[test]
    fn test_issue_serialization() {
        let issue = JiraIssue {
            key: "TEST-123".to_string(),
            id: "12345".to_string(),
            self_url: Some("https://test.atlassian.net/rest/api/2/issue/12345".to_string()),
            fields: IssueFields {
                summary: "Test issue".to_string(),
                description: Some("Test description".to_string()),
                issue_type: IssueType {
                    id: "1".to_string(),
                    name: "Task".to_string(),
                    description: Some("A task issue type".to_string()),
                    icon_url: None,
                    subtask: false,
                },
                status: IssueStatus {
                    id: "1".to_string(),
                    name: "To Do".to_string(),
                    description: Some("Initial status".to_string()),
                    category: None,
                },
                priority: None,
                assignee: None,
                reporter: None,
                project: Project {
                    id: "10001".to_string(),
                    key: "TEST".to_string(),
                    name: "Test Project".to_string(),
                    description: None,
                    project_type_key: None,
                    avatar_urls: None,
                },
                created: None,
                updated: None,
                resolution_date: None,
                labels: vec![],
                components: vec![],
                parent: None,
                custom_fields: HashMap::new(),
            },
        };

        let serialized = serde_json::to_string(&issue);
        assert!(serialized.is_ok());

        let deserialized: JiraIssue = serde_json::from_str(&serialized.unwrap()).unwrap();
        assert_eq!(deserialized.key, issue.key);
        assert_eq!(deserialized.fields.summary, issue.fields.summary);
    }
}
