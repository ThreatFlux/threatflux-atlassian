//! What the Service Management endpoints send and receive.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::adf::{AdfDocument, RichText};
use crate::error::{AtlassianError, Result};
use crate::link::cursor_in_link;
use crate::rest::{id_as_text, next_offset, null_as_default, repeats, starts_too_early};

/// The most service desks one [`RequestQuery`] can name.
pub const MAX_SERVICE_DESKS_PER_QUERY: usize = 100;

/// One page of a Service Management list.
///
/// Ask for the next page with the offset [`next_start`](Self::next_start) gives,
/// until it gives none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", bound(deserialize = "T: Deserialize<'de>"))]
#[non_exhaustive]
pub struct ServicePage<T> {
    /// The items on this page.
    #[serde(default, deserialize_with = "null_as_default")]
    pub values: Vec<T>,
    /// Offset of the first item on this page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u64>,
    /// The page size Atlassian applied, which can be lower than the one asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// How many items are on this page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Whether this is the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_last_page: Option<bool>,
    /// Links to the pages around this one.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<PageLinks>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl<T> ServicePage<T> {
    /// The offset of the next page, or `None` once there is nothing left to read.
    #[must_use]
    pub fn next_start(&self) -> Option<u64> {
        next_offset(self.start, self.values.len(), None, self.is_last_page)
    }

    /// The cursor of the next page, for a list that is read by cursor.
    ///
    /// Only the knowledge base searches hand one out. Any other list gives `None`
    /// here and is read with [`next_start`](Self::next_start). The last page and an
    /// empty one end the list, whatever their link says.
    #[must_use]
    pub fn next_cursor(&self) -> Option<String> {
        if self.values.is_empty() || self.is_last_page == Some(true) {
            return None;
        }
        cursor_in_link(self.links.as_ref()?.next.as_deref()?)
    }
}

impl<T> crate::rest::Page for ServicePage<T> {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        repeats(self.next_cursor().as_deref(), sent("cursor").as_deref())
            || starts_too_early(self.start, self.values.len(), sent("start"))
    }
}

/// Who can read a comment or the files attached with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommentVisibility {
    /// The customer sees it on the portal.
    Public,
    /// Only agents see it.
    Internal,
}

impl CommentVisibility {
    /// The value of the `public` member.
    pub(crate) const fn is_public(self) -> bool {
        matches!(self, Self::Public)
    }
}

/// An answer to an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApprovalDecision {
    /// Approve the request.
    Approve,
    /// Decline the request.
    Decline,
}

impl ApprovalDecision {
    /// The word Jira takes for this answer.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Decline => "decline",
        }
    }
}

/// Links to the pages around one page.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PageLinks {
    /// This page.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// The next page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// The page before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    /// Where the API is served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// The context path of the site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Links Atlassian attaches to a resource.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Links {
    /// API URL of the resource.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A point in time, in the forms Service Management writes it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServiceDate {
    /// Milliseconds since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_millis: Option<i64>,
    /// ISO 8601 form, such as `2015-10-08T14:42:00+0700`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso8601: Option<String>,
    /// The form the Jira REST API uses, which adds milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jira: Option<String>,
    /// Text to show, such as `Monday 14:42 PM`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A length of time.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServiceDuration {
    /// Milliseconds. Negative for the time left on an SLA that was missed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub millis: Option<i64>,
    /// Text to show, such as `4h 240m`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The version of Service Management a site runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SoftwareInfo {
    /// Service Management version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Version of the Jira platform below it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_version: Option<String>,
    /// When it was built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_date: Option<ServiceDate>,
    /// The change it was built from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_change_set: Option<String>,
    /// Whether the site has a licence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_licensed_for_use: Option<bool>,
    /// Links to the resource.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A customer or agent.
/// The privacy settings of the account decide which members are present.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServiceUser {
    /// Atlassian account id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Name to show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_address: Option<String>,
    /// Whether the account is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Time zone of the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// Links to the account.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<UserLinks>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Links to an account.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UserLinks {
    /// API URL of the account.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Jira platform URL of the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jira_rest: Option<String>,
    /// Avatar URLs by size, such as `48x48`.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub avatar_urls: BTreeMap<String, String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A customer to create or invite.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateCustomer {
    /// Email address of the customer.
    pub email: String,
    /// Name to show for the customer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl CreateCustomer {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            display_name: None,
        }
    }

    /// Sets [`display_name`](Self::display_name).
    #[must_use]
    pub fn with_display_name(mut self, display_name: impl Into<String>) -> Self {
        self.display_name = Some(display_name.into());
        self
    }
}

/// A service desk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServiceDesk {
    /// Service desk id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Id of the Jira project behind it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Key of the Jira project behind it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_key: Option<String>,
    /// Name of the project and the desk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    /// Project type, such as `service_desk`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_type_key: Option<String>,
    /// Links to the desk.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A group of customers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Organization {
    /// Organization id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Organization name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Id of the group behind it in the site's directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Whether an identity provider manages the organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scim_managed: Option<bool>,
    /// When it was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<ServiceDate>,
    /// Links to the organization.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The keys of the properties stored on a resource.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PropertyKeys {
    /// The keys.
    #[serde(
        rename = "entityPropertyKeyBeans",
        alias = "keys",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub keys: Vec<PropertyKey>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The key of one property.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PropertyKey {
    /// Property key.
    pub key: String,
    /// API URL of the property.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A JSON document stored on a resource under a key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EntityProperty {
    /// Property key.
    pub key: String,
    /// The document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A queue of a service desk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Queue {
    /// Queue id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Queue name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The JQL that decides what is in the queue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jql: Option<String>,
    /// The fields the queue shows.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub fields: Vec<String>,
    /// How many requests are in it, when the read asked for the count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_count: Option<u64>,
    /// Links to the queue.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// An issue in a queue.
/// The members of `fields` are the ones the queue shows, in the form the v2 API writes
/// them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct QueueIssue {
    /// Issue id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Issue key.
    pub key: String,
    /// API URL of the issue.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Field values by field id.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub fields: BTreeMap<String, Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A type of request that customers can raise.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestType {
    /// Request type id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Request type name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What the type is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Help shown on the form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_text: Option<String>,
    /// Id of the Jira issue type behind it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_type_id: Option<String>,
    /// Id of the service desk it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_desk_id: Option<String>,
    /// Id of the customer portal it is shown on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_id: Option<String>,
    /// Ids of the groups it is shown in. A type in no group is hidden from the portal.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub group_ids: Vec<String>,
    /// Icon of the type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<RequestTypeIcon>,
    /// The fields of its form, when the read expanded `field`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<RequestTypeFields>,
    /// The practice it belongs to, such as incidents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub practice: Option<String>,
    /// `OPEN` or `RESTRICTED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restriction_status: Option<String>,
    /// Whether the caller can raise a request of this type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_create_request: Option<bool>,
    /// What the read could have expanded.
    #[serde(
        rename = "_expands",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub expands: Vec<String>,
    /// Links to the type.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The icon of a request type.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestTypeIcon {
    /// Icon id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Where the image is.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<IconLinks>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Where the images of an icon are.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IconLinks {
    /// Image URLs by size, such as `48x48`.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub icon_urls: BTreeMap<String, String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The form of a request type.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestTypeFields {
    /// The fields, in order.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub request_type_fields: Vec<RequestTypeField>,
    /// Whether the caller can raise a request for someone else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_raise_on_behalf_of: Option<bool>,
    /// Whether the caller can add participants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_add_request_participants: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One field of a request type's form.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestTypeField {
    /// Field id, the name to set it by.
    pub field_id: String,
    /// Label on the form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Help shown with the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether a request needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// Whether the form shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible: Option<bool>,
    /// The values it takes, for a field with fixed choices.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub valid_values: Vec<FieldValue>,
    /// The values it starts with.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub default_values: Vec<FieldValue>,
    /// The values a hidden field is set to.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub preset_values: Vec<String>,
    /// The Jira schema of the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jira_schema: Option<Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A choice of a field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FieldValue {
    /// The value to send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Text to show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The choices below this one, for a cascading field.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub children: Vec<Self>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A group of request types on the portal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestTypeGroup {
    /// Group id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Group name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A request type to create.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateRequestType {
    /// Id of the Jira issue type behind it.
    pub issue_type_id: String,
    /// Request type name.
    pub name: String,
    /// What the type is for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Help shown on the form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help_text: Option<String>,
}

impl CreateRequestType {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(issue_type_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            issue_type_id: issue_type_id.into(),
            name: name.into(),
            description: None,
            help_text: None,
        }
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets [`help_text`](Self::help_text).
    #[must_use]
    pub fn with_help_text(mut self, help_text: impl Into<String>) -> Self {
        self.help_text = Some(help_text.into());
        self
    }
}

/// Which permissions to look up.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CheckRequestTypePermissions {
    /// The request types to check.
    pub request_type_ids: Vec<u64>,
    /// `canCreateRequest`, `canAdminister` or both.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
    /// The account to check for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

impl CheckRequestTypePermissions {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(request_type_ids: impl IntoIterator<Item = u64>) -> Self {
        Self {
            request_type_ids: request_type_ids.into_iter().collect(),
            permissions: None,
            account_id: None,
        }
    }

    /// Sets [`permissions`](Self::permissions).
    #[must_use]
    pub fn with_permissions(
        mut self,
        permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.permissions = Some(permissions.into_iter().map(Into::into).collect());
        self
    }

    /// Sets [`account_id`](Self::account_id).
    #[must_use]
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }
}

/// The request types an account has each permission for.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestTypePermissions {
    /// Types it can raise a request of.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub can_create_request: Vec<u64>,
    /// Types it can administer.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub can_administer: Vec<u64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A customer request.
/// The members that hold a page or another resource are present only when the read
/// expanded them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CustomerRequest {
    /// Id of the Jira issue behind the request.
    #[serde(deserialize_with = "id_as_text")]
    pub issue_id: String,
    /// Key of the Jira issue behind the request.
    pub issue_key: String,
    /// Summary of the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Request type id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_type_id: Option<String>,
    /// Service desk id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_desk_id: Option<String>,
    /// When it was raised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_date: Option<ServiceDate>,
    /// Who it was raised by or for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reporter: Option<ServiceUser>,
    /// What the customer filled in. Hidden fields are not listed.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub request_field_values: Vec<RequestFieldValue>,
    /// The status the customer sees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_status: Option<RequestStatus>,
    /// The service desk, from `serviceDesk`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_desk: Option<ServiceDesk>,
    /// The request type, from `requestType`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_type: Option<RequestType>,
    /// The participants, from `participant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participants: Option<ServicePage<ServiceUser>>,
    /// The SLAs, from `sla`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla: Option<ServicePage<SlaInformation>>,
    /// The status history, from `status`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ServicePage<RequestStatus>>,
    /// The attachments, from `attachment`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<ServicePage<RequestAttachment>>,
    /// The comments, from `comment`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comments: Option<ServicePage<RequestComment>>,
    /// What the caller can do, from `action`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<RequestActions>,
    /// What the read could have expanded.
    #[serde(
        rename = "_expands",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub expands: Vec<String>,
    /// Links to the request.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<RequestLinks>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Links to a request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestLinks {
    /// API URL of the request.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// The request on the customer portal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<String>,
    /// The issue as an agent sees it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Jira platform URL of the issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jira_rest: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A field the customer filled in.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestFieldValue {
    /// Field id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_id: Option<String>,
    /// Label on the form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// The value as HTML, where it has a formatted form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_value: Option<Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A status of a request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestStatus {
    /// Status name, as the customer sees it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// `UNDEFINED`, `NEW`, `INDETERMINATE` or `DONE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_category: Option<String>,
    /// When the request got this status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_date: Option<ServiceDate>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What the caller can do with a request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestActions {
    /// Whether they can attach a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_attachment: Option<RequestAction>,
    /// Whether they can comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_comment: Option<RequestAction>,
    /// Whether they can add a participant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_participant: Option<RequestAction>,
    /// Whether they can remove a participant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_participant: Option<RequestAction>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Whether one action is open to the caller.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestAction {
    /// Whether they can take it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A customer request to raise.
/// Which fields it needs depends on the request type: see
/// [`get_request_type_fields`](super::ServiceManagement::get_request_type_fields).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateCustomerRequest {
    /// Service desk id.
    pub service_desk_id: String,
    /// Request type id.
    pub request_type_id: String,
    /// Field values by field id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_field_values: Option<BTreeMap<String, Value>>,
    /// Account ids of the participants. A caller who is only a customer may not be
    /// allowed to set it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_participants: Option<Vec<String>>,
    /// Account id of the customer the request is for. Only an agent can set it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raise_on_behalf_of: Option<String>,
    /// Whether rich text fields hold Atlassian Document Format instead of text.
    /// Atlassian marks this experimental.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_adf_request: Option<bool>,
    /// Answers to the form attached to the request type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub form: Option<RequestForm>,
    /// Extra information on the channel the request came through. Atlassian marks this
    /// experimental.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

impl CreateCustomerRequest {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(service_desk_id: impl Into<String>, request_type_id: impl Into<String>) -> Self {
        Self {
            service_desk_id: service_desk_id.into(),
            request_type_id: request_type_id.into(),
            request_field_values: None,
            request_participants: None,
            raise_on_behalf_of: None,
            is_adf_request: None,
            form: None,
            channel: None,
        }
    }

    /// Sets [`request_field_values`](Self::request_field_values).
    #[must_use]
    pub fn with_request_field_values(
        mut self,
        request_field_values: BTreeMap<String, Value>,
    ) -> Self {
        self.request_field_values = Some(request_field_values);
        self
    }

    /// Sets [`request_participants`](Self::request_participants).
    #[must_use]
    pub fn with_request_participants(
        mut self,
        request_participants: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.request_participants =
            Some(request_participants.into_iter().map(Into::into).collect());
        self
    }

    /// Sets [`raise_on_behalf_of`](Self::raise_on_behalf_of).
    #[must_use]
    pub fn with_raise_on_behalf_of(mut self, raise_on_behalf_of: impl Into<String>) -> Self {
        self.raise_on_behalf_of = Some(raise_on_behalf_of.into());
        self
    }

    /// Sets [`is_adf_request`](Self::is_adf_request).
    #[must_use]
    pub const fn with_is_adf_request(mut self, is_adf_request: bool) -> Self {
        self.is_adf_request = Some(is_adf_request);
        self
    }

    /// Sets [`form`](Self::form).
    #[must_use]
    pub fn with_form(mut self, form: RequestForm) -> Self {
        self.form = Some(form);
        self
    }

    /// Sets [`channel`](Self::channel).
    #[must_use]
    pub fn with_channel(mut self, channel: impl Into<String>) -> Self {
        self.channel = Some(channel.into());
        self
    }
}

impl CreateCustomerRequest {
    /// Sets one field.
    #[must_use]
    pub fn with_field(mut self, field_id: impl Into<String>, value: impl Into<Value>) -> Self {
        self.request_field_values
            .get_or_insert_default()
            .insert(field_id.into(), value.into());
        self
    }

    /// Sets one rich text field, and marks the request as carrying Atlassian
    /// Document Format.
    ///
    /// The mark covers the whole request, so set every rich text field this way
    /// once one is.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the text is not a document Jira would take.
    pub fn with_rich_text_field(
        self,
        field_id: impl Into<String>,
        text: impl Into<RichText>,
    ) -> Result<Self> {
        let document = serde_json::to_value(text.into().into_wire()?)?;
        Ok(self
            .with_field(field_id, document)
            .with_is_adf_request(true))
    }
}

/// Answers to the form attached to a request type.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[non_exhaustive]
pub struct RequestForm {
    /// Answers by form field id.
    pub answers: BTreeMap<String, FormAnswer>,
}

impl RequestForm {
    /// A form with no answer yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            answers: BTreeMap::new(),
        }
    }

    /// Refuses rich text that breaks the nesting rules, as every other write does.
    pub(crate) fn validate(&self) -> Result<()> {
        for document in self
            .answers
            .values()
            .filter_map(|answer| answer.adf.as_ref())
        {
            document.validate()?;
        }
        Ok(())
    }

    /// Answers one form field.
    #[must_use]
    pub fn with_answer(mut self, field_id: impl Into<String>, answer: FormAnswer) -> Self {
        self.answers.insert(field_id.into(), answer);
        self
    }
}

/// The answer to one form field. Set the member that fits the field.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FormAnswer {
    /// Free text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Rich text. It is checked before the request is sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adf: Option<AdfDocument>,
    /// A date, such as `2023-07-06`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    /// A time, such as `14:35`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Ids of the choices made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choices: Option<Vec<String>>,
    /// Account ids of the users chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub users: Option<Vec<String>>,
    /// Temporary attachment ids.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<String>>,
}

impl FormAnswer {
    /// An answer with nothing in it yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`text`](Self::text).
    #[must_use]
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = Some(text.into());
        self
    }

    /// Sets [`adf`](Self::adf).
    #[must_use]
    pub fn with_adf(mut self, adf: AdfDocument) -> Self {
        self.adf = Some(adf);
        self
    }

    /// Sets [`date`](Self::date).
    #[must_use]
    pub fn with_date(mut self, date: impl Into<String>) -> Self {
        self.date = Some(date.into());
        self
    }

    /// Sets [`time`](Self::time).
    #[must_use]
    pub fn with_time(mut self, time: impl Into<String>) -> Self {
        self.time = Some(time.into());
        self
    }

    /// Sets [`choices`](Self::choices).
    #[must_use]
    pub fn with_choices(mut self, choices: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.choices = Some(choices.into_iter().map(Into::into).collect());
        self
    }

    /// Sets [`users`](Self::users).
    #[must_use]
    pub fn with_users(mut self, users: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.users = Some(users.into_iter().map(Into::into).collect());
        self
    }

    /// Sets [`files`](Self::files).
    #[must_use]
    pub fn with_files(mut self, files: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.files = Some(files.into_iter().map(Into::into).collect());
        self
    }
}

/// What Jira found when it checked a request without raising it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestValidation {
    /// Whether the request could be raised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid: Option<bool>,
    /// One sentence on why not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// A stable name for the reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_key: Option<String>,
    /// Problems that belong to no single field.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub error_messages: Vec<String>,
    /// Problems by request field.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub field_errors: Vec<FieldError>,
    /// Problems by form field.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub form_errors: Vec<FormError>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A problem with one request field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FieldError {
    /// Field id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// What is wrong with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A problem with a form.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FormError {
    /// A stable name for the problem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Short summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// What is wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// HTTP status of the problem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u64>,
    /// The parts of the form it is about.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub context: Vec<FormErrorContext>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A part of a form.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FormErrorContext {
    /// Id of the part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// What kind of part it is.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub context_type: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A comment on a request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestComment {
    /// Comment id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// The comment, in wiki markup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The comment as HTML, when the read expanded `renderedBody`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_body: Option<RenderedBody>,
    /// Whether the customer can see it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<bool>,
    /// Who wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<ServiceUser>,
    /// When it was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<ServiceDate>,
    /// Files attached with it, when the read expanded `attachment`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<ServicePage<RequestAttachment>>,
    /// What the read could have expanded.
    #[serde(
        rename = "_expands",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub expands: Vec<String>,
    /// Links to the comment.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Text as HTML.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RenderedBody {
    /// The HTML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A file attached to a request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestAttachment {
    /// File name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    /// Who attached it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<ServiceUser>,
    /// When it was attached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<ServiceDate>,
    /// Size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Where the file is.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<AttachmentLinks>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl RequestAttachment {
    /// The attachment id, which Service Management gives only inside the links.
    ///
    /// It is what
    /// [`get_attachment_content`](super::ServiceManagement::get_attachment_content)
    /// takes.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        let url = self.links.as_ref()?.jira_rest.as_deref()?;
        let (_, id) = url.rsplit_once("/attachment/")?;
        (!id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit())).then_some(id)
    }
}

/// Links to an attachment.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AttachmentLinks {
    /// API URL of the attachment.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Jira platform URL of the attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jira_rest: Option<String>,
    /// Where a signed-in browser finds the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Where a signed-in browser finds the thumbnail, for an image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Files that were uploaded and are not on a request yet.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TemporaryAttachments {
    /// The files, in the order they were sent.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub temporary_attachments: Vec<TemporaryAttachment>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One uploaded file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TemporaryAttachment {
    /// The id to attach it by.
    pub temporary_attachment_id: String,
    /// The name it was uploaded under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What attaching files to a request created.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AttachedFiles {
    /// The comment that carries them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<RequestComment>,
    /// The files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<ServicePage<RequestAttachment>>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How a request does against one SLA.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SlaInformation {
    /// SLA id. Atlassian's own examples leave it out, so it may have to be read from
    /// the links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// SLA name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The cycles that ended.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub completed_cycles: Vec<SlaCycle>,
    /// The cycle that is running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ongoing_cycle: Option<SlaCycle>,
    /// How the site shows the SLA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla_display_format: Option<String>,
    /// Links to the SLA.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One cycle of an SLA.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SlaCycle {
    /// When it started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<ServiceDate>,
    /// When it ended. Only on a completed cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_time: Option<ServiceDate>,
    /// When it is, or was, missed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breach_time: Option<ServiceDate>,
    /// Whether the goal was missed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breached: Option<bool>,
    /// Whether the clock is stopped. Only on the ongoing cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    /// Whether it is inside working hours now. Only on the ongoing cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within_calendar_hours: Option<bool>,
    /// The time allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_duration: Option<ServiceDuration>,
    /// The time used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_time: Option<ServiceDuration>,
    /// The time left. Negative once the goal is missed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_time: Option<ServiceDuration>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A step the customer can take on a request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CustomerTransition {
    /// Transition id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Transition name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// An approval on a request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Approval {
    /// Approval id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// What is being approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `approved`, `declined` or `pending`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_decision: Option<String>,
    /// Whether the caller can answer it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_answer_approval: Option<bool>,
    /// Who has to answer, and what they said.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub approvers: Vec<Approver>,
    /// When it was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_date: Option<ServiceDate>,
    /// When it was settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_date: Option<ServiceDate>,
    /// Links to the approval.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// One person asked to approve.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Approver {
    /// The person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<ServiceUser>,
    /// `approved`, `declined` or `pending`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_decision: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Whether the caller is told about a request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct NotificationSubscription {
    /// Whether they are.
    pub subscribed: bool,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What a customer said about how a request went.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Feedback {
    /// The kind of feedback, `csat`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub feedback_type: Option<String>,
    /// From 1 to 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating: Option<u64>,
    /// What they wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<FeedbackComment>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The text of feedback.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FeedbackComment {
    /// The text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A knowledge base article.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Article {
    /// Article title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The part that matched the search.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    /// Where the article is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ArticleSource>,
    /// Where to read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<ArticleContent>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Where an article is kept.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ArticleSource {
    /// The product that holds it, `confluence`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub source_type: Option<String>,
    /// Id of the Confluence page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_id: Option<String>,
    /// Key of the Confluence space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_key: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Where to read an article.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ArticleContent {
    /// URL of the article's body, for an `iframe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iframe_src: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// An Assets workspace of the site.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AssetsWorkspace {
    /// The id the Assets REST API takes.
    pub workspace_id: String,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Options for a list that takes only a page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PageQuery {
    /// Offset of the first item.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl PageQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for listing organizations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OrganizationQuery {
    /// Only organizations this account is in. Needs an agent licence.
    pub account_id: Option<String>,
    /// Offset of the first item.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl OrganizationQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`account_id`](Self::account_id).
    #[must_use]
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.account_id {
            pairs.push(("accountId", value.clone()));
        }
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for listing the customers of a service desk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CustomerQuery {
    /// Text to match against name and email address.
    pub query: Option<String>,
    /// Offset of the first item.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl CustomerQuery {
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

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.query {
            pairs.push(("query", value.clone()));
        }
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for listing queues.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct QueueQuery {
    /// Whether to count the requests in each queue.
    pub include_count: Option<bool>,
    /// Offset of the first item.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl QueueQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`include_count`](Self::include_count).
    #[must_use]
    pub const fn with_include_count(mut self, include_count: bool) -> Self {
        self.include_count = Some(include_count);
        self
    }

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.include_count {
            pairs.push(("includeCount", value.to_string()));
        }
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for listing the request types of a service desk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestTypeQuery {
    /// Text to match against name and description.
    pub search_query: Option<String>,
    /// Only types in this group.
    pub group_id: Option<String>,
    /// Whether a search also returns types that are hidden from the portal.
    pub include_hidden_request_types_in_search: Option<bool>,
    /// `open` or `restricted`.
    pub restriction_status: Option<String>,
    /// What to expand, such as `field`.
    pub expand: Vec<String>,
    /// Offset of the first item.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl RequestTypeQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`search_query`](Self::search_query).
    #[must_use]
    pub fn with_search_query(mut self, search_query: impl Into<String>) -> Self {
        self.search_query = Some(search_query.into());
        self
    }

    /// Sets [`group_id`](Self::group_id).
    #[must_use]
    pub fn with_group_id(mut self, group_id: impl Into<String>) -> Self {
        self.group_id = Some(group_id.into());
        self
    }

    /// Sets [`include_hidden_request_types_in_search`](Self::include_hidden_request_types_in_search).
    #[must_use]
    pub const fn with_include_hidden_request_types_in_search(
        mut self,
        include_hidden_request_types_in_search: bool,
    ) -> Self {
        self.include_hidden_request_types_in_search = Some(include_hidden_request_types_in_search);
        self
    }

    /// Sets [`restriction_status`](Self::restriction_status).
    #[must_use]
    pub fn with_restriction_status(mut self, restriction_status: impl Into<String>) -> Self {
        self.restriction_status = Some(restriction_status.into());
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.search_query {
            pairs.push(("searchQuery", value.clone()));
        }
        if let Some(value) = &self.group_id {
            pairs.push(("groupId", value.clone()));
        }
        if let Some(value) = self.include_hidden_request_types_in_search {
            pairs.push(("includeHiddenRequestTypesInSearch", value.to_string()));
        }
        if let Some(value) = &self.restriction_status {
            pairs.push(("restrictionStatus", value.clone()));
        }
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
        }
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for listing the request types of every service desk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AllRequestTypesQuery {
    /// Text to match against name and description.
    pub search_query: Option<String>,
    /// Only types of these service desks.
    pub service_desk_ids: Vec<String>,
    /// Whether a search also returns types that are hidden from the portal.
    pub include_hidden_request_types_in_search: Option<bool>,
    /// `open` or `restricted`.
    pub restriction_status: Option<String>,
    /// What to expand, such as `field`.
    pub expand: Vec<String>,
    /// Offset of the first item.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl AllRequestTypesQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`search_query`](Self::search_query).
    #[must_use]
    pub fn with_search_query(mut self, search_query: impl Into<String>) -> Self {
        self.search_query = Some(search_query.into());
        self
    }

    /// Sets [`service_desk_ids`](Self::service_desk_ids).
    #[must_use]
    pub fn with_service_desk_ids(
        mut self,
        service_desk_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.service_desk_ids = service_desk_ids.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`include_hidden_request_types_in_search`](Self::include_hidden_request_types_in_search).
    #[must_use]
    pub const fn with_include_hidden_request_types_in_search(
        mut self,
        include_hidden_request_types_in_search: bool,
    ) -> Self {
        self.include_hidden_request_types_in_search = Some(include_hidden_request_types_in_search);
        self
    }

    /// Sets [`restriction_status`](Self::restriction_status).
    #[must_use]
    pub fn with_restriction_status(mut self, restriction_status: impl Into<String>) -> Self {
        self.restriction_status = Some(restriction_status.into());
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.search_query {
            pairs.push(("searchQuery", value.clone()));
        }
        pairs.extend(
            self.service_desk_ids
                .iter()
                .map(|value| ("serviceDeskId", value.clone())),
        );
        if let Some(value) = self.include_hidden_request_types_in_search {
            pairs.push(("includeHiddenRequestTypesInSearch", value.to_string()));
        }
        if let Some(value) = &self.restriction_status {
            pairs.push(("restrictionStatus", value.clone()));
        }
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
        }
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for listing customer requests.
/// Without any, Jira decides whose requests to list. Name
/// [`request_ownership`](Self::request_ownership) to be sure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestQuery {
    /// Text to match against the summary. `*` and `?` are wildcards.
    pub search_term: Option<String>,
    /// Whose requests to list: `OWNED_REQUESTS`, `PARTICIPATED_REQUESTS`,
    /// `ORGANIZATION`, `ALL_ORGANIZATIONS`, `APPROVER` or `ALL_REQUESTS`.
    pub request_ownership: Vec<String>,
    /// `OPEN_REQUESTS`, `CLOSED_REQUESTS` or `ALL_REQUESTS`.
    pub request_status: Option<String>,
    /// `MY_PENDING_APPROVAL` or `MY_HISTORY_APPROVAL`, with the ownership `APPROVER`.
    pub approval_status: Option<String>,
    /// Only requests of this organization, with the ownership `ORGANIZATION`.
    pub organization_id: Option<String>,
    /// Only requests of this service desk. Not together with `service_desk_ids`.
    pub service_desk_id: Option<String>,
    /// Only requests of these service desks, up to [`MAX_SERVICE_DESKS_PER_QUERY`].
    /// Desks the caller cannot see are skipped.
    pub service_desk_ids: Vec<String>,
    /// Only requests of this type. Needs exactly one service desk.
    pub request_type_id: Option<String>,
    /// What to expand, such as `serviceDesk`, `requestType`, `participant`, `sla`,
    /// `status`, `attachment`, `action` or `comment`.
    pub expand: Vec<String>,
    /// Offset of the first item.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl RequestQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`search_term`](Self::search_term).
    #[must_use]
    pub fn with_search_term(mut self, search_term: impl Into<String>) -> Self {
        self.search_term = Some(search_term.into());
        self
    }

    /// Sets [`request_ownership`](Self::request_ownership).
    #[must_use]
    pub fn with_request_ownership(
        mut self,
        request_ownership: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.request_ownership = request_ownership.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`request_status`](Self::request_status).
    #[must_use]
    pub fn with_request_status(mut self, request_status: impl Into<String>) -> Self {
        self.request_status = Some(request_status.into());
        self
    }

    /// Sets [`approval_status`](Self::approval_status).
    #[must_use]
    pub fn with_approval_status(mut self, approval_status: impl Into<String>) -> Self {
        self.approval_status = Some(approval_status.into());
        self
    }

    /// Sets [`organization_id`](Self::organization_id).
    #[must_use]
    pub fn with_organization_id(mut self, organization_id: impl Into<String>) -> Self {
        self.organization_id = Some(organization_id.into());
        self
    }

    /// Sets [`service_desk_id`](Self::service_desk_id).
    #[must_use]
    pub fn with_service_desk_id(mut self, service_desk_id: impl Into<String>) -> Self {
        self.service_desk_id = Some(service_desk_id.into());
        self
    }

    /// Sets [`service_desk_ids`](Self::service_desk_ids).
    #[must_use]
    pub fn with_service_desk_ids(
        mut self,
        service_desk_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.service_desk_ids = service_desk_ids.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`request_type_id`](Self::request_type_id).
    #[must_use]
    pub fn with_request_type_id(mut self, request_type_id: impl Into<String>) -> Self {
        self.request_type_id = Some(request_type_id.into());
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.search_term {
            pairs.push(("searchTerm", value.clone()));
        }
        pairs.extend(
            self.request_ownership
                .iter()
                .map(|value| ("requestOwnership", value.clone())),
        );
        if let Some(value) = &self.request_status {
            pairs.push(("requestStatus", value.clone()));
        }
        if let Some(value) = &self.approval_status {
            pairs.push(("approvalStatus", value.clone()));
        }
        if let Some(value) = &self.organization_id {
            pairs.push(("organizationId", value.clone()));
        }
        if let Some(value) = &self.service_desk_id {
            pairs.push(("serviceDeskId", value.clone()));
        }
        if !self.service_desk_ids.is_empty() {
            pairs.push(("serviceDeskIds", self.service_desk_ids.join(",")));
        }
        if let Some(value) = &self.request_type_id {
            pairs.push(("requestTypeId", value.clone()));
        }
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
        }
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

impl RequestQuery {
    /// Refuses the combinations Jira answers with a 400.
    pub(crate) fn validate(&self) -> Result<()> {
        let desks = self.service_desk_ids.len();
        if desks > MAX_SERVICE_DESKS_PER_QUERY {
            return Err(AtlassianError::validation(format!(
                "one request list can name {MAX_SERVICE_DESKS_PER_QUERY} service desks, not {desks}"
            )));
        }
        if self.service_desk_id.is_some() && desks > 0 {
            return Err(AtlassianError::validation(
                "name service desks through service_desk_id or service_desk_ids, not both",
            ));
        }
        if self.request_type_id.is_some() && self.service_desk_id.is_none() && desks != 1 {
            return Err(AtlassianError::validation(
                "listing requests of one request type needs exactly one service desk",
            ));
        }
        Ok(())
    }
}

/// Options for listing the comments on a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommentQuery {
    /// Whether to return public comments. Jira does by default.
    pub public: Option<bool>,
    /// Whether to return internal comments. Jira does by default.
    pub internal: Option<bool>,
    /// What to expand: `attachment` or `renderedBody`.
    pub expand: Vec<String>,
    /// Offset of the first item.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl CommentQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`public`](Self::public).
    #[must_use]
    pub const fn with_public(mut self, public: bool) -> Self {
        self.public = Some(public);
        self
    }

    /// Sets [`internal`](Self::internal).
    #[must_use]
    pub const fn with_internal(mut self, internal: bool) -> Self {
        self.internal = Some(internal);
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.public {
            pairs.push(("public", value.to_string()));
        }
        if let Some(value) = self.internal {
            pairs.push(("internal", value.to_string()));
        }
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
        }
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for searching the knowledge base.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArticleQuery {
    /// Whether to mark the matched words in the title and excerpt. Off by default.
    pub highlight: Option<bool>,
    /// The page to read, from [`ServicePage::next_cursor`].
    pub cursor: Option<String>,
    /// Whether the cursor leads to the page before. Off by default.
    pub prev: Option<bool>,
    /// Offset of the first item. Atlassian has deprecated it in favour of the cursor.
    pub start: Option<u64>,
    /// Largest number of items to return.
    pub limit: Option<u64>,
}

impl ArticleQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`highlight`](Self::highlight).
    #[must_use]
    pub const fn with_highlight(mut self, highlight: bool) -> Self {
        self.highlight = Some(highlight);
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`prev`](Self::prev).
    #[must_use]
    pub const fn with_prev(mut self, prev: bool) -> Self {
        self.prev = Some(prev);
        self
    }

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.highlight {
            pairs.push(("highlight", value.to_string()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.prev {
            pairs.push(("prev", value.to_string()));
        }
        if let Some(value) = self.start {
            pairs.push(("start", value.to_string()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}
