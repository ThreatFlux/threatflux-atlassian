//! What the Confluence endpoints answer with.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::adf::AdfDocument;
use crate::error::Result;
use crate::link::cursor_in_link;
use crate::rest::{id_as_text, next_offset, null_as_default, starts_too_early};

/// Reads an id that can be missing, and that v1 replies write as a number.
fn optional_id<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Id(#[serde(deserialize_with = "id_as_text")] String);

    Ok(Option::<Id>::deserialize(deserializer)?.map(|id| id.0))
}

/// One page of a list that is read by cursor.
///
/// Ask for the next page with the cursor [`next_cursor`](Self::next_cursor) gives,
/// until it gives none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
#[non_exhaustive]
pub struct CursorPage<T> {
    /// The items on this page.
    #[serde(default, deserialize_with = "null_as_default")]
    pub results: Vec<T>,
    /// Links to the next page and to the site.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl<T> CursorPage<T> {
    /// The cursor of the next page, or `None` once there is nothing left to read.
    ///
    /// A page can hold fewer items than were asked for, or none, and still have a
    /// next one. Confluence leaves the link out at the end of the list, so the link
    /// decides and not the number of items.
    ///
    /// A page whose link leads back to the cursor it was asked with never gets here:
    /// the call that reads it fails, so a loop over this ends.
    #[must_use]
    pub fn next_cursor(&self) -> Option<String> {
        cursor_in_link(self.links.as_ref()?.next.as_deref()?)
    }
}

impl<T> crate::rest::Page for CursorPage<T> {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        let next = self.next_cursor();
        next.is_some() && next == sent("cursor")
    }
}

/// One page of a list that the older v1 endpoints answer with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", bound(deserialize = "T: Deserialize<'de>"))]
#[non_exhaustive]
pub struct ResultPage<T> {
    /// The items on this page.
    #[serde(default, deserialize_with = "null_as_default")]
    pub results: Vec<T>,
    /// Offset of the first item on this page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u64>,
    /// The page size Confluence applied, which can be lower than the one asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// How many items there are in all. Only searches say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    /// Links to the next page and to the site.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl<T> ResultPage<T> {
    /// The cursor of the next page of [`search`](super::Confluence::search).
    #[must_use]
    pub fn next_cursor(&self) -> Option<String> {
        cursor_in_link(self.links.as_ref()?.next.as_deref()?)
    }

    /// The offset of the next page, for a list that is read by offset.
    #[must_use]
    pub fn next_start(&self) -> Option<u64> {
        next_offset(self.start, self.results.len(), self.total_size, None)
    }
}

impl<T> crate::rest::Page for ResultPage<T> {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        let next = self.next_cursor();
        (next.is_some() && next == sent("cursor"))
            || starts_too_early(self.start, self.results.len(), sent("start"))
    }
}

/// A list that comes with a single item because the request asked to include it.
///
/// It holds the first items only. Where [`has_more`](Self::has_more) says there are
/// others, read the whole list with its own method.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
#[non_exhaustive]
pub struct Included<T> {
    /// The first items of the list.
    #[serde(default, deserialize_with = "null_as_default")]
    pub results: Vec<T>,
    /// Whether the list goes on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<IncludedMeta>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl<T> Included<T> {
    /// Whether there are items beyond the ones included.
    #[must_use]
    pub fn has_more(&self) -> bool {
        self.meta
            .as_ref()
            .is_some_and(|meta| meta.has_more == Some(true))
    }
}

/// A user or a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Principal {
    /// `user` or `group` on content; `USER`, `GROUP` or `ACCESS_CLASS` on a space
    /// role.
    pub principal_type: String,
    /// The account id of a user, or the id of a group.
    pub principal_id: String,
}

impl Principal {
    /// Creates a principal of any type.
    pub fn new(principal_type: impl Into<String>, principal_id: impl Into<String>) -> Self {
        Self {
            principal_type: principal_type.into(),
            principal_id: principal_id.into(),
        }
    }

    /// A user, as content permissions name one. A space role spells the type `USER`, so
    /// use [`new`](Self::new) there.
    pub fn user(account_id: impl Into<String>) -> Self {
        Self::new("user", account_id)
    }

    /// A group, as content permissions name one. A space role spells the type `GROUP`, so
    /// use [`new`](Self::new) there.
    pub fn group(group_id: impl Into<String>) -> Self {
        Self::new("group", group_id)
    }
}

/// What is known about the rest of an included list.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IncludedMeta {
    /// Whether there are items beyond the ones included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_more: Option<bool>,
    /// Where the rest starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Links that come with a reply. Those that start with `/` are relative to `base`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Links {
    /// The item in the web interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webui: Option<String>,
    /// The editor of the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editui: Option<String>,
    /// A short link to the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tinyui: Option<String>,
    /// The file of an attachment. It refuses API tokens; use
    /// [`download_attachment`](super::Confluence::download_attachment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<String>,
    /// The next page of a list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// The address of the site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// The item in the API.
    #[serde(rename = "self", default, skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Content in one representation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BodyValue {
    /// The name of the representation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub representation: Option<String>,
    /// The content. An `atlas_doc_format` value is a JSON document written as text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Content, in the representations that were asked for.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Body {
    /// The XHTML-based storage format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<BodyValue>,
    /// Atlassian Document Format, as text. See [`document`](Self::document).
    #[serde(
        rename = "atlas_doc_format",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub atlas_doc_format: Option<BodyValue>,
    /// HTML as the page shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<BodyValue>,
    /// HTML for use outside Confluence.
    #[serde(
        rename = "export_view",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub export_view: Option<BodyValue>,
    /// `export_view` as someone who is not signed in sees it.
    #[serde(
        rename = "anonymous_export_view",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub anonymous_export_view: Option<BodyValue>,
    /// HTML with its styles.
    #[serde(
        rename = "styled_view",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub styled_view: Option<BodyValue>,
    /// The format of the old editor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<BodyValue>,
    /// The body of custom content that is not a Confluence format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<BodyValue>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl Body {
    /// Parses the `atlas_doc_format` value, if the reply has one.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Parse`](crate::AtlassianError::Parse) if the value is not a
    /// document.
    pub fn document(&self) -> Result<Option<AdfDocument>> {
        let value = self.atlas_doc_format.as_ref();
        value
            .and_then(|body| body.value.as_deref())
            .map(|value| serde_json::from_str(value).map_err(Into::into))
            .transpose()
    }
}

/// One version of an item.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Version {
    /// The version number, counting from 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u64>,
    /// The note its author left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Account id of its author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_id: Option<String>,
    /// Whether watchers were not told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minor_edit: Option<bool>,
    /// Whether the item became another kind of content. Only a single version says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type_modified: Option<bool>,
    /// Account ids of the people who worked on it. Only a single version says.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub collaborators: Vec<String>,
    /// The version before. Only a single version says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_version: Option<u64>,
    /// The version after. Only a single version says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_version: Option<u64>,
    /// The item as it was, in a list of versions.
    // Confluence names this member after the kind of content.
    #[serde(
        default,
        alias = "attachment",
        alias = "blogpost",
        alias = "comment",
        alias = "custom",
        alias = "page",
        skip_serializing_if = "Option::is_none"
    )]
    pub content: Option<VersionContent>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// An item as it was in one version.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VersionContent {
    /// Id of the item.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub id: Option<String>,
    /// Its title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Its content, if a representation was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Label {
    /// Label id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// The label itself.
    pub name: String,
    /// `global`, `my`, `team` or `system`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Someone who liked an item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Like {
    /// Account id.
    pub account_id: String,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How many people liked an item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LikeCount {
    /// The number of likes.
    pub count: u64,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Something the caller may do.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Operation {
    /// What, such as `read` or `delete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// To which kind of item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_type: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What the caller may do with an item.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PermittedOperations {
    /// The operations.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub operations: Vec<Operation>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A value an app stored on an item under a key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ContentProperty {
    /// Property id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// The key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The value, which is any JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// Its version. An update needs the next number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A value an app stored on a space under a key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpaceProperty {
    /// Property id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// The key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The value, which is any JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Account id of who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Its version. An update needs the next number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Page {
    /// Page id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// `current`, `draft`, `archived`, `historical`, `trashed` or `deleted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Page title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of the space.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub space_id: Option<String>,
    /// Id of what the page is under.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_id: Option<String>,
    /// `page`, `folder`, `whiteboard`, `database` or `embed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_type: Option<String>,
    /// Where the page is among its siblings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<i64>,
    /// Account id of who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_id: Option<String>,
    /// Account id of its owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    /// Account id of the owner before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_owner_id: Option<String>,
    /// `live` for a live doc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtype: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// The version this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// The content, if a representation was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    /// Its labels, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Included<Label>>,
    /// Its properties, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Included<ContentProperty>>,
    /// What the caller may do, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<Included<Operation>>,
    /// Who liked it, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub likes: Option<Included<Like>>,
    /// Its versions, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Included<Version>>,
    /// Whether the caller starred it, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_favorited_by_current_user: Option<bool>,
    /// Links to the page.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A blog post.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct BlogPost {
    /// Blog post id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// `current`, `draft`, `historical`, `trashed` or `deleted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Its title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of the space.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub space_id: Option<String>,
    /// Account id of who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_id: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// The version this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// The content, if a representation was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    /// Its labels, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Included<Label>>,
    /// Its properties, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Included<ContentProperty>>,
    /// What the caller may do, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<Included<Operation>>,
    /// Who liked it, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub likes: Option<Included<Like>>,
    /// Its versions, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Included<Version>>,
    /// Whether the caller starred it, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_favorited_by_current_user: Option<bool>,
    /// Links to the blog post.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Content of a type an app defined.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CustomContent {
    /// Custom content id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Its type, such as `forge:<app>:<environment>:<key>`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Its status, such as `current`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Its title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of the space, if that is what holds it.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub space_id: Option<String>,
    /// Id of the page, if that is what holds it.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub page_id: Option<String>,
    /// Id of the blog post, if that is what holds it.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub blog_post_id: Option<String>,
    /// Id of the custom content, if that is what holds it.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_content_id: Option<String>,
    /// Account id of who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_id: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// The version this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// The content, if a representation was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    /// Its labels, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Included<Label>>,
    /// Its properties, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Included<ContentProperty>>,
    /// What the caller may do, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<Included<Operation>>,
    /// Its versions, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Included<Version>>,
    /// Links to it.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A folder, whiteboard, database or Smart Link in the page tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TreeItem {
    /// Its id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// `folder`, `whiteboard`, `database` or `embed`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub item_type: Option<String>,
    /// Its status, such as `current`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Its title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of what it is under.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_id: Option<String>,
    /// What kind of content that is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_type: Option<String>,
    /// Where it is among its siblings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<i64>,
    /// Account id of who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_id: Option<String>,
    /// Account id of its owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Id of the space.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub space_id: Option<String>,
    /// Where a Smart Link points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embed_url: Option<String>,
    /// The version this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// Links to it.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A child, descendant or ancestor in the page tree. Read the item itself for the rest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TreeEntry {
    /// Its id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// `page`, `folder`, `whiteboard`, `database`, `embed`, or the type of custom
    /// content.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub entry_type: Option<String>,
    /// `current` or `archived`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Its title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of the space. Lists of children say.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub space_id: Option<String>,
    /// Id of what it is under. Lists of descendants say.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_id: Option<String>,
    /// How far below the starting point it is. Lists of descendants say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<u64>,
    /// Where it is among its siblings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_position: Option<i64>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A comment, below the content or beside its text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Comment {
    /// Comment id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Its status, such as `current`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Its title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of the page it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub page_id: Option<String>,
    /// Id of the blog post it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub blog_post_id: Option<String>,
    /// Id of the attachment it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub attachment_id: Option<String>,
    /// Id of the custom content it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_content_id: Option<String>,
    /// Id of the comment it answers.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_comment_id: Option<String>,
    /// The version this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// The text, if a representation was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    /// `open`, `resolved`, `reopened` or `dangling`, for an inline comment. `dangling`
    /// means the text it was on is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_status: Option<String>,
    /// Account id of who last resolved or reopened it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_last_modifier_id: Option<String>,
    /// When that was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_last_modified_at: Option<String>,
    /// The text an inline comment is on, and its properties if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<CommentProperties>,
    /// What the caller may do, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<Included<Operation>>,
    /// Who liked it, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub likes: Option<Included<Like>>,
    /// Its versions, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Included<Version>>,
    /// Links to it.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The text an inline comment is on, with the properties of the comment.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CommentProperties {
    /// Reference of the marker in the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_marker_ref: Option<String>,
    /// The text that was selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_original_selection: Option<String>,
    /// The first properties, if asked for.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub results: Vec<ContentProperty>,
    /// Whether there are more properties.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<IncludedMeta>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A file on a page, blog post or custom content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Attachment {
    /// Attachment id, such as `att456`.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// `current`, `archived` or `trashed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// File name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// When it was uploaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Id of the page it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub page_id: Option<String>,
    /// Id of the blog post it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub blog_post_id: Option<String>,
    /// Id of the custom content it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_content_id: Option<String>,
    /// Media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// The media type in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type_description: Option<String>,
    /// The note left with the upload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// The id a document refers to the file by. It is not the attachment id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    /// Size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    /// The attachment in the web interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webui_link: Option<String>,
    /// Link to the file. It refuses API tokens; use
    /// [`download_attachment`](super::Confluence::download_attachment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_link: Option<String>,
    /// The version this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// Its labels, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Included<Label>>,
    /// Its properties, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Included<ContentProperty>>,
    /// What the caller may do, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<Included<Operation>>,
    /// Its versions, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Included<Version>>,
    /// Links to it.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A space.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Space {
    /// Space id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Space key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Space name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `global`, `collaboration`, `knowledge_base`, `personal`, `system`, `onboarding`
    /// or `xflow_sample_space`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub space_type: Option<String>,
    /// `current`, `archived` or `trashed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Account id of who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_id: Option<String>,
    /// Account id of its owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_owner_id: Option<String>,
    /// The alias its URLs use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_active_alias: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Id of its home page.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub homepage_id: Option<String>,
    /// Its description, if a representation was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<SpaceDescription>,
    /// Its icon, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<SpaceIcon>,
    /// Its labels, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Included<Label>>,
    /// Its properties, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Included<SpaceProperty>>,
    /// What the caller may do, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<Included<Operation>>,
    /// Who may do what, if asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Included<SpacePermission>>,
    /// Links to it.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A space as the first API answers with it when it is changed.
///
/// Read it with [`get_space`](super::Confluence::get_space) for the rest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ChangedSpace {
    /// Space id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Space key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Space name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `current` or `archived`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The description of a space.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpaceDescription {
    /// As plain text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain: Option<BodyValue>,
    /// As HTML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<BodyValue>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The icon of a space.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpaceIcon {
    /// Path of the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Path an OAuth app downloads the image from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_download_link: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Something a user or group may do in a space.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpacePermission {
    /// Permission id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Who may.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<SpacePrincipal>,
    /// What they may do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<SpaceOperation>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Who a space permission is for.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpacePrincipal {
    /// `user`, `group` or `role`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub principal_type: Option<String>,
    /// Account id or group id.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub id: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// What a space permission allows.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpaceOperation {
    /// The operation, such as `create`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The kind of item it applies to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_type: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A permission that a space role can hold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AvailableSpacePermission {
    /// Permission id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// What it allows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Permissions it needs beside it.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub required_permission_ids: Vec<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A named set of space permissions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpaceRole {
    /// Role id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// `SYSTEM` or `CUSTOM`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub role_type: Option<String>,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What it is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Ids of the permissions it holds.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub space_permissions: Vec<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A change to a space role that Confluence is still making.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpaceRoleTask {
    /// Id of the task that makes the change.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub task_id: Option<String>,
    /// Role id.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub id: Option<String>,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What it is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How far a site is in moving to space roles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpaceRoleMode {
    /// `PRE_ROLES`, `ROLES_TRANSITION` or `ROLES`.
    pub mode: String,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Who a space role is assigned to, as Confluence reports it.
///
/// Both members can be missing. Name a principal in a request with [`Principal`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AssignedPrincipal {
    /// `USER`, `GROUP` or `ACCESS_CLASS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_type: Option<String>,
    /// The account id of a user, or the id of a group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
}

/// A role that someone has in a space.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RoleAssignment {
    /// Who has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<AssignedPrincipal>,
    /// Id of the role.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub role_id: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Whether an item has restrictions of its own.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RestrictionState {
    /// `OPEN`, `EDIT_RESTRICTED` or `VIEW_RESTRICTED`. What a parent restricts is not
    /// counted.
    pub state: String,
    /// When the restriction was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Account id of who set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A permission given on an item itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ContentPermission {
    /// `read` or `update`.
    pub operation: String,
    /// Who has it.
    pub principal: Principal,
    /// When it was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Account id of who gave it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A level of data classification that the organization defined.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ClassificationLevel {
    /// Level id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// `DRAFT`, `PUBLISHED` or `ARCHIVED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Where it is in the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<i64>,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What it means.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// How to handle the content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guideline: Option<String>,
    /// The color it shows in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A checkbox item on a page or blog post.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Task {
    /// Task id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Id of the task within its page.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub local_id: Option<String>,
    /// Id of the space.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub space_id: Option<String>,
    /// Id of the page it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub page_id: Option<String>,
    /// Id of the blog post it is on.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub blog_post_id: Option<String>,
    /// `complete` or `incomplete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// The text, if a representation was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    /// Account id of who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Account id of who has to do it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_to: Option<String>,
    /// Account id of who ticked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_by: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// When it was last changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// When it is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<String>,
    /// When it was ticked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A user. What they keep private is empty or missing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ConfluenceUser {
    /// Account id. An anonymous user has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// `atlassian`, `app` or `customer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_type: Option<String>,
    /// `active`, `inactive`, `closed` or `unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_status: Option<String>,
    /// Email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Public name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_name: Option<String>,
    /// Display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Time zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// Id of their personal space.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub personal_space_id: Option<String>,
    /// Whether they are a guest from outside.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_external_collaborator: Option<bool>,
    /// Their picture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_picture: Option<ProfilePicture>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The picture of a user.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ProfilePicture {
    /// Path of the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Whether it is the one everybody starts with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_default: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Which addresses have no access to the site.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AccessCheck {
    /// Addresses without access.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub emails_without_access: Vec<String>,
    /// Entries that are not addresses.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub invalid_emails: Vec<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Content as the v1 endpoints describe it. Read it through v2 for the full model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LegacyContent {
    /// Content id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// `page`, `blogpost`, `attachment`, `comment` or a custom type.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Its status, such as `current`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Its title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Links to it.
    #[serde(rename = "_links", default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Something a search found.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SearchResult {
    /// Its title, with the match marked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The text around the match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    /// Path of the item on the site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// `content`, `space` or `user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    /// When it was last changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// The same in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_last_modified: Option<String>,
    /// How well it matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// The item, if it is content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<LegacyContent>,
    /// The item, if it is a user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<ConfluenceUser>,
    /// The item, if it is a space, in the v1 form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A task that Confluence started and that goes on after the reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LongTaskRef {
    /// Id to read its progress with.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// Where its progress is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<LongTaskLinks>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Where to read the progress of a task.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LongTaskLinks {
    /// Path of the task, below `/wiki`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// How far a task is. Wait for `finished`, then look at `successful`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LongTask {
    /// Task id.
    #[serde(deserialize_with = "id_as_text")]
    pub id: String,
    /// What it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<TaskMessage>,
    /// How long it has run, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_time: Option<u64>,
    /// How much of it is done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentage_complete: Option<u64>,
    /// Whether it has ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished: Option<bool>,
    /// Whether it ended well. It means nothing before the task has finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successful: Option<bool>,
    /// The state it is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// What it reports.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub messages: Vec<TaskMessage>,
    /// What went wrong.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub errors: Vec<TaskMessage>,
    /// More about it, such as the page a copy made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_details: Option<Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A message of a task.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TaskMessage {
    /// The name of the message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The message in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translation: Option<String>,
    /// What the message is about.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub args: Vec<Value>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The page that was moved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MovedPage {
    /// Page id.
    #[serde(deserialize_with = "id_as_text")]
    pub page_id: String,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A state such as "In progress" that an item shows beside its title.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ContentState {
    /// State id.
    #[serde(
        default,
        deserialize_with = "optional_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub id: Option<String>,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its color, such as `#ff7452`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The state of an item.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ContentStateReport {
    /// The state, or `None` if it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_state: Option<ContentState>,
    /// When it was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The states the caller can give an item.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AvailableContentStates {
    /// The ones the space suggests.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub space_content_states: Vec<ContentState>,
    /// The ones the caller used last, at most three.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub custom_content_states: Vec<ContentState>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// A conversion between representations. Wait for the status `COMPLETED`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Conversion {
    /// `WORKING`, `QUEUED`, `RERUNNING`, `COMPLETED` or `FAILED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// The converted content, once it is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// What it was converted to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub representation: Option<String>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// The version that a restore made.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RestoredVersion {
    /// Its number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u64>,
    /// Its note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    /// Whether watchers were not told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minor_edit: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}
