//! What the Confluence endpoints are asked with.

use serde::Serialize;

use super::model::Principal;
use crate::adf::RichText;
use crate::error::Result;

/// Content to write, in one representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BodyInput {
    /// The name of the representation: `storage`, `atlas_doc_format`, `wiki`, or
    /// `raw` for custom content.
    pub representation: String,
    /// The content.
    pub value: String,
}

impl BodyInput {
    /// Content in any representation.
    pub fn new(representation: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            representation: representation.into(),
            value: value.into(),
        }
    }

    /// Content in the storage format, which is XHTML with Confluence's own tags.
    ///
    /// The value is sent as it is. Escape text that comes from outside, or use
    /// [`document`](Self::document), where text cannot become markup.
    pub fn storage(value: impl Into<String>) -> Self {
        Self::new("storage", value)
    }

    /// Content in wiki markup, which Confluence converts as it saves it.
    pub fn wiki(value: impl Into<String>) -> Self {
        Self::new("wiki", value)
    }

    /// Content as a document. Plain text becomes paragraphs.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`](crate::AtlassianError::Validation) if the
    /// document is not one Confluence would take.
    pub fn document(content: impl Into<RichText>) -> Result<Self> {
        let document = content.into().into_wire()?;
        Ok(Self::new(
            "atlas_doc_format",
            serde_json::to_string(&document)?,
        ))
    }
}

/// Where a copied page goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
#[non_exhaustive]
pub enum CopyDestination {
    /// To the top level of the space with this key.
    Space(String),
    /// Under the page with this id.
    ParentPage(String),
    /// Under the page, folder or other content with this id.
    ParentContent(String),
    /// Over the page with this id, whose content is replaced.
    ExistingPage(String),
}

/// Where a page goes, relative to another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MovePosition {
    /// Beside the other page, before it.
    Before,
    /// Beside the other page, after it.
    After,
    /// Under the other page.
    Append,
}

impl MovePosition {
    /// The path segment that names the position.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Before => "before",
            Self::After => "after",
            Self::Append => "append",
        }
    }
}

/// Which permissions to take off an item.
///
/// Confluence reads a request without a filter as "all of them", so that is a choice
/// of its own here and not what is left when a filter was forgotten.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PermissionRemoval {
    /// Every permission given on the item itself.
    Everything,
    /// Whatever this user or group has.
    Principal(Principal),
    /// One operation, `read` or `update`, of this user or group.
    Operation(String, Principal),
}

impl PermissionRemoval {
    /// The query parameters that describe the removal.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let (operation, principal) = match self {
            Self::Everything => (None, None),
            Self::Principal(principal) => (None, Some(principal)),
            Self::Operation(operation, principal) => (Some(operation), Some(principal)),
        };
        let mut pairs = Vec::new();
        if let Some(operation) = operation {
            pairs.push(("operation", operation.clone()));
        }
        if let Some(principal) = principal {
            pairs.push(("principal-type", principal.principal_type.clone()));
            pairs.push(("principal-id", principal.principal_id.clone()));
        }
        pairs
    }
}

/// The state to give an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum ContentStateInput {
    /// A state that exists already.
    Existing {
        /// Id of the state.
        id: u64,
    },
    /// A state of the caller's own, if the space allows those.
    Custom {
        /// Its name, of at most 20 characters.
        name: String,
        /// Its color, such as `#ff7452`.
        color: String,
    },
}

/// Something a user can watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchTarget<'a> {
    /// A page, blog post or other content, by id.
    Content(&'a str),
    /// A space, by key.
    Space(&'a str),
    /// A label, by name.
    Label(&'a str),
}

impl<'a> WatchTarget<'a> {
    /// The two path segments that name the target.
    pub(crate) const fn segments(self) -> (&'static str, &'a str) {
        match self {
            Self::Content(id) => ("content", id),
            Self::Space(key) => ("space", key),
            Self::Label(name) => ("label", name),
        }
    }
}

/// The version an update makes.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VersionInput {
    /// The number of the new version, which is the current number plus one. Confluence
    /// answers 409 if someone else saved that number first.
    pub number: u64,
    /// A note about the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl VersionInput {
    /// Creates the request from its required members.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self {
            number,
            message: None,
        }
    }

    /// Sets [`message`](Self::message).
    #[must_use]
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }
}

/// The text of a page that an inline comment is put on.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TextSelection {
    /// The text itself.
    pub text_selection: String,
    /// How often the text occurs on the page.
    pub text_selection_match_count: u64,
    /// Which of those is meant, counting from 0.
    pub text_selection_match_index: u64,
}

impl TextSelection {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(
        text_selection: impl Into<String>,
        text_selection_match_count: u64,
        text_selection_match_index: u64,
    ) -> Self {
        Self {
            text_selection: text_selection.into(),
            text_selection_match_count,
            text_selection_match_index,
        }
    }
}

/// A page to create. It is published unless `status` is `draft`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreatePage {
    /// Id of the space, not its key.
    pub space_id: String,
    /// `current` or `draft`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// The title, which a published page has to have.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of the page or folder to put it under. Without one it goes under the home
    /// page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// The content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<BodyInput>,
    /// `live` for a live doc.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtype: Option<String>,
    /// Whether the page is made in the web content format that other products embed.
    #[serde(skip)]
    pub embedded: Option<bool>,
    /// Whether only the caller can see and edit it.
    #[serde(skip)]
    pub private: Option<bool>,
    /// Whether it goes to the top level of the space instead of under the home page.
    /// Not together with a parent.
    #[serde(skip)]
    pub root_level: Option<bool>,
}

impl CreatePage {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(space_id: impl Into<String>) -> Self {
        Self {
            space_id: space_id.into(),
            status: None,
            title: None,
            parent_id: None,
            body: None,
            subtype: None,
            embedded: None,
            private: None,
            root_level: None,
        }
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = Some(status.into());
        self
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`parent_id`](Self::parent_id).
    #[must_use]
    pub fn with_parent_id(mut self, parent_id: impl Into<String>) -> Self {
        self.parent_id = Some(parent_id.into());
        self
    }

    /// Sets [`body`](Self::body).
    #[must_use]
    pub fn with_body(mut self, body: BodyInput) -> Self {
        self.body = Some(body);
        self
    }

    /// Sets [`subtype`](Self::subtype).
    #[must_use]
    pub fn with_subtype(mut self, subtype: impl Into<String>) -> Self {
        self.subtype = Some(subtype.into());
        self
    }

    /// Sets [`embedded`](Self::embedded).
    #[must_use]
    pub const fn with_embedded(mut self, embedded: bool) -> Self {
        self.embedded = Some(embedded);
        self
    }

    /// Sets [`private`](Self::private).
    #[must_use]
    pub const fn with_private(mut self, private: bool) -> Self {
        self.private = Some(private);
        self
    }

    /// Sets [`root_level`](Self::root_level).
    #[must_use]
    pub const fn with_root_level(mut self, root_level: bool) -> Self {
        self.root_level = Some(root_level);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.embedded {
            pairs.push(("embedded", value.to_string()));
        }
        if let Some(value) = self.private {
            pairs.push(("private", value.to_string()));
        }
        if let Some(value) = self.root_level {
            pairs.push(("root-level", value.to_string()));
        }
        pairs
    }
}

/// The new state of a page. Confluence replaces the title and the body with these.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdatePage {
    /// `current`, or `draft` to change the draft.
    pub status: String,
    /// The title.
    pub title: String,
    /// Id of the space.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    /// Id of the parent, to move the page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Account id of the owner, to hand the page over.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    /// The content.
    pub body: BodyInput,
    /// The version this makes.
    pub version: VersionInput,
}

impl UpdatePage {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(title: impl Into<String>, body: BodyInput, version: VersionInput) -> Self {
        Self {
            status: "current".into(),
            title: title.into(),
            space_id: None,
            parent_id: None,
            owner_id: None,
            body,
            version,
        }
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = status.into();
        self
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl Into<String>) -> Self {
        self.space_id = Some(space_id.into());
        self
    }

    /// Sets [`parent_id`](Self::parent_id).
    #[must_use]
    pub fn with_parent_id(mut self, parent_id: impl Into<String>) -> Self {
        self.parent_id = Some(parent_id.into());
        self
    }

    /// Sets [`owner_id`](Self::owner_id).
    #[must_use]
    pub fn with_owner_id(mut self, owner_id: impl Into<String>) -> Self {
        self.owner_id = Some(owner_id.into());
        self
    }
}

/// A blog post to create. It is published unless `status` is `draft`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateBlogPost {
    /// Id of the space, not its key.
    pub space_id: String,
    /// `current` or `draft`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// The title, which a published post has to have.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<BodyInput>,
    /// The date to show, in RFC 3339 form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Whether only the caller can see and edit it.
    #[serde(skip)]
    pub private: Option<bool>,
}

impl CreateBlogPost {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(space_id: impl Into<String>) -> Self {
        Self {
            space_id: space_id.into(),
            status: None,
            title: None,
            body: None,
            created_at: None,
            private: None,
        }
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = Some(status.into());
        self
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`body`](Self::body).
    #[must_use]
    pub fn with_body(mut self, body: BodyInput) -> Self {
        self.body = Some(body);
        self
    }

    /// Sets [`created_at`](Self::created_at).
    #[must_use]
    pub fn with_created_at(mut self, created_at: impl Into<String>) -> Self {
        self.created_at = Some(created_at.into());
        self
    }

    /// Sets [`private`](Self::private).
    #[must_use]
    pub const fn with_private(mut self, private: bool) -> Self {
        self.private = Some(private);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.private {
            pairs.push(("private", value.to_string()));
        }
        pairs
    }
}

/// The new state of a blog post. Confluence replaces the title and the body with these.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateBlogPost {
    /// `current`, or `draft` to change the draft.
    pub status: String,
    /// The title.
    pub title: String,
    /// Id of the space.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    /// The content.
    pub body: BodyInput,
    /// The version this makes.
    pub version: VersionInput,
    /// The date to show, in RFC 3339 form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl UpdateBlogPost {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(title: impl Into<String>, body: BodyInput, version: VersionInput) -> Self {
        Self {
            status: "current".into(),
            title: title.into(),
            space_id: None,
            body,
            version,
            created_at: None,
        }
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = status.into();
        self
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl Into<String>) -> Self {
        self.space_id = Some(space_id.into());
        self
    }

    /// Sets [`created_at`](Self::created_at).
    #[must_use]
    pub fn with_created_at(mut self, created_at: impl Into<String>) -> Self {
        self.created_at = Some(created_at.into());
        self
    }
}

/// Custom content to create. Set exactly one of the four ids that can hold it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateCustomContent {
    /// Its type, such as `forge:<app>:<environment>:<key>`.
    #[serde(rename = "type")]
    pub content_type: String,
    /// Its title.
    pub title: String,
    /// Its content.
    pub body: BodyInput,
    /// Its status, such as `current`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Id of the space that holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    /// Id of the page that holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_id: Option<String>,
    /// Id of the blog post that holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blog_post_id: Option<String>,
    /// Id of the custom content that holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_content_id: Option<String>,
}

impl CreateCustomContent {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(content_type: impl Into<String>, title: impl Into<String>, body: BodyInput) -> Self {
        Self {
            content_type: content_type.into(),
            title: title.into(),
            body,
            status: None,
            space_id: None,
            page_id: None,
            blog_post_id: None,
            custom_content_id: None,
        }
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = Some(status.into());
        self
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl Into<String>) -> Self {
        self.space_id = Some(space_id.into());
        self
    }

    /// Sets [`page_id`](Self::page_id).
    #[must_use]
    pub fn with_page_id(mut self, page_id: impl Into<String>) -> Self {
        self.page_id = Some(page_id.into());
        self
    }

    /// Sets [`blog_post_id`](Self::blog_post_id).
    #[must_use]
    pub fn with_blog_post_id(mut self, blog_post_id: impl Into<String>) -> Self {
        self.blog_post_id = Some(blog_post_id.into());
        self
    }

    /// Sets [`custom_content_id`](Self::custom_content_id).
    #[must_use]
    pub fn with_custom_content_id(mut self, custom_content_id: impl Into<String>) -> Self {
        self.custom_content_id = Some(custom_content_id.into());
        self
    }
}

/// The new state of custom content.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateCustomContent {
    /// Its type, which cannot change.
    #[serde(rename = "type")]
    pub content_type: String,
    /// Its status.
    pub status: String,
    /// Its title.
    pub title: String,
    /// Its content.
    pub body: BodyInput,
    /// The version this makes.
    pub version: VersionInput,
    /// Id of the space that holds it. It cannot move to another space.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    /// Id of the page that holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_id: Option<String>,
    /// Id of the blog post that holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blog_post_id: Option<String>,
    /// Id of the custom content that holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_content_id: Option<String>,
}

impl UpdateCustomContent {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(
        content_type: impl Into<String>,
        title: impl Into<String>,
        body: BodyInput,
        version: VersionInput,
    ) -> Self {
        Self {
            content_type: content_type.into(),
            status: "current".into(),
            title: title.into(),
            body,
            version,
            space_id: None,
            page_id: None,
            blog_post_id: None,
            custom_content_id: None,
        }
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = status.into();
        self
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl Into<String>) -> Self {
        self.space_id = Some(space_id.into());
        self
    }

    /// Sets [`page_id`](Self::page_id).
    #[must_use]
    pub fn with_page_id(mut self, page_id: impl Into<String>) -> Self {
        self.page_id = Some(page_id.into());
        self
    }

    /// Sets [`blog_post_id`](Self::blog_post_id).
    #[must_use]
    pub fn with_blog_post_id(mut self, blog_post_id: impl Into<String>) -> Self {
        self.blog_post_id = Some(blog_post_id.into());
        self
    }

    /// Sets [`custom_content_id`](Self::custom_content_id).
    #[must_use]
    pub fn with_custom_content_id(mut self, custom_content_id: impl Into<String>) -> Self {
        self.custom_content_id = Some(custom_content_id.into());
        self
    }
}

/// A folder to create.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateFolder {
    /// Id of the space, not its key.
    pub space_id: String,
    /// Its title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of what to put it under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
}

impl CreateFolder {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(space_id: impl Into<String>) -> Self {
        Self {
            space_id: space_id.into(),
            title: None,
            parent_id: None,
        }
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`parent_id`](Self::parent_id).
    #[must_use]
    pub fn with_parent_id(mut self, parent_id: impl Into<String>) -> Self {
        self.parent_id = Some(parent_id.into());
        self
    }
}

/// A whiteboard to create.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateWhiteboard {
    /// Id of the space, not its key.
    pub space_id: String,
    /// Its title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of what to put it under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// The template to start from, such as `2x2-prioritization`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_key: Option<String>,
    /// The language of the template, such as `de-DE`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// Whether only the caller can see and edit it.
    #[serde(skip)]
    pub private: Option<bool>,
}

impl CreateWhiteboard {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(space_id: impl Into<String>) -> Self {
        Self {
            space_id: space_id.into(),
            title: None,
            parent_id: None,
            template_key: None,
            locale: None,
            private: None,
        }
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`parent_id`](Self::parent_id).
    #[must_use]
    pub fn with_parent_id(mut self, parent_id: impl Into<String>) -> Self {
        self.parent_id = Some(parent_id.into());
        self
    }

    /// Sets [`template_key`](Self::template_key).
    #[must_use]
    pub fn with_template_key(mut self, template_key: impl Into<String>) -> Self {
        self.template_key = Some(template_key.into());
        self
    }

    /// Sets [`locale`](Self::locale).
    #[must_use]
    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    /// Sets [`private`](Self::private).
    #[must_use]
    pub const fn with_private(mut self, private: bool) -> Self {
        self.private = Some(private);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.private {
            pairs.push(("private", value.to_string()));
        }
        pairs
    }
}

/// A database to create.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateDatabase {
    /// Id of the space, not its key.
    pub space_id: String,
    /// Its title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of what to put it under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Whether only the caller can see and edit it.
    #[serde(skip)]
    pub private: Option<bool>,
}

impl CreateDatabase {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(space_id: impl Into<String>) -> Self {
        Self {
            space_id: space_id.into(),
            title: None,
            parent_id: None,
            private: None,
        }
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`parent_id`](Self::parent_id).
    #[must_use]
    pub fn with_parent_id(mut self, parent_id: impl Into<String>) -> Self {
        self.parent_id = Some(parent_id.into());
        self
    }

    /// Sets [`private`](Self::private).
    #[must_use]
    pub const fn with_private(mut self, private: bool) -> Self {
        self.private = Some(private);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.private {
            pairs.push(("private", value.to_string()));
        }
        pairs
    }
}

/// A Smart Link to put in the page tree.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateSmartLink {
    /// Id of the space, not its key.
    pub space_id: String,
    /// Where it points.
    pub embed_url: String,
    /// Its title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Id of what to put it under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
}

impl CreateSmartLink {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(space_id: impl Into<String>, embed_url: impl Into<String>) -> Self {
        Self {
            space_id: space_id.into(),
            embed_url: embed_url.into(),
            title: None,
            parent_id: None,
        }
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`parent_id`](Self::parent_id).
    #[must_use]
    pub fn with_parent_id(mut self, parent_id: impl Into<String>) -> Self {
        self.parent_id = Some(parent_id.into());
        self
    }
}

/// A space to create. Confluence needs a key or an alias.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateSpace {
    /// Its name.
    pub name: String,
    /// Its key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The alias its URLs use. Letters and digits, at most 255.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Its description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<SpaceDescriptionInput>,
    /// Who has which role in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_assignments: Option<Vec<RoleAssignmentInput>>,
    /// Id of a space to copy the access settings from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_space_access_configuration: Option<u64>,
    /// Whether only the caller can see it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create_private_space: Option<bool>,
    /// The template to start from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_key: Option<String>,
}

impl CreateSpace {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            key: None,
            alias: None,
            description: None,
            role_assignments: None,
            copy_space_access_configuration: None,
            create_private_space: None,
            template_key: None,
        }
    }

    /// Sets [`key`](Self::key).
    #[must_use]
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Sets [`alias`](Self::alias).
    #[must_use]
    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        self.alias = Some(alias.into());
        self
    }

    /// Sets [`description`](Self::description).
    #[must_use]
    pub fn with_description(mut self, description: SpaceDescriptionInput) -> Self {
        self.description = Some(description);
        self
    }

    /// Sets [`role_assignments`](Self::role_assignments).
    #[must_use]
    pub fn with_role_assignments(
        mut self,
        role_assignments: impl IntoIterator<Item = RoleAssignmentInput>,
    ) -> Self {
        self.role_assignments = Some(role_assignments.into_iter().collect());
        self
    }

    /// Sets [`copy_space_access_configuration`](Self::copy_space_access_configuration).
    #[must_use]
    pub const fn with_copy_space_access_configuration(
        mut self,
        copy_space_access_configuration: u64,
    ) -> Self {
        self.copy_space_access_configuration = Some(copy_space_access_configuration);
        self
    }

    /// Sets [`create_private_space`](Self::create_private_space).
    #[must_use]
    pub const fn with_create_private_space(mut self, create_private_space: bool) -> Self {
        self.create_private_space = Some(create_private_space);
        self
    }

    /// Sets [`template_key`](Self::template_key).
    #[must_use]
    pub fn with_template_key(mut self, template_key: impl Into<String>) -> Self {
        self.template_key = Some(template_key.into());
        self
    }
}

/// The description of a new space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct SpaceDescriptionInput {
    /// The text.
    pub value: String,
    /// The representation. Confluence takes only `plain`.
    pub representation: String,
}

impl SpaceDescriptionInput {
    /// A description in plain text.
    pub fn plain(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            representation: "plain".into(),
        }
    }
}

/// A role to give someone in a space.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RoleAssignmentInput {
    /// Who gets it. The types are `USER`, `GROUP` and `ACCESS_CLASS` here.
    pub principal: Principal,
    /// Id of the role. Without one, the role they have is taken away.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_id: Option<String>,
}

impl RoleAssignmentInput {
    /// Creates the request from its required members.
    #[must_use]
    pub const fn new(principal: Principal) -> Self {
        Self {
            principal,
            role_id: None,
        }
    }

    /// Sets [`role_id`](Self::role_id).
    #[must_use]
    pub fn with_role_id(mut self, role_id: impl Into<String>) -> Self {
        self.role_id = Some(role_id.into());
        self
    }
}

/// A change to a space. What is not set stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateSpace {
    /// Its name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its description, in plain text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `current` or `archived`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

impl UpdateSpace {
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

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = Some(status.into());
        self
    }
}

/// A space role to create, or the new state of one.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SpaceRoleInput {
    /// Its name.
    pub name: String,
    /// What it is for.
    pub description: String,
    /// Ids of the permissions it holds.
    pub space_permissions: Vec<String>,
    /// On an update, the role that anonymous users get if they cannot keep this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anonymous_reassignment_role_id: Option<String>,
    /// On an update, the role that guests get if they cannot keep this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_reassignment_role_id: Option<String>,
}

impl SpaceRoleInput {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        space_permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            space_permissions: space_permissions.into_iter().map(Into::into).collect(),
            anonymous_reassignment_role_id: None,
            guest_reassignment_role_id: None,
        }
    }

    /// Sets [`anonymous_reassignment_role_id`](Self::anonymous_reassignment_role_id).
    #[must_use]
    pub fn with_anonymous_reassignment_role_id(
        mut self,
        anonymous_reassignment_role_id: impl Into<String>,
    ) -> Self {
        self.anonymous_reassignment_role_id = Some(anonymous_reassignment_role_id.into());
        self
    }

    /// Sets [`guest_reassignment_role_id`](Self::guest_reassignment_role_id).
    #[must_use]
    pub fn with_guest_reassignment_role_id(
        mut self,
        guest_reassignment_role_id: impl Into<String>,
    ) -> Self {
        self.guest_reassignment_role_id = Some(guest_reassignment_role_id.into());
        self
    }
}

/// An operation, and who gets to do it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ContentPermissionInput {
    /// `read` or `update`. `update` includes `read`.
    pub operation: String,
    /// Who gets it.
    pub principals: Vec<Principal>,
}

impl ContentPermissionInput {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(
        operation: impl Into<String>,
        principals: impl IntoIterator<Item = Principal>,
    ) -> Self {
        Self {
            operation: operation.into(),
            principals: principals.into_iter().collect(),
        }
    }
}

/// A change to an inline comment.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpdateInlineComment {
    /// The version this makes.
    pub version: VersionInput,
    /// The new text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<BodyInput>,
    /// Whether the comment is resolved. `false` opens it again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<bool>,
}

impl UpdateInlineComment {
    /// Creates the request from its required members.
    #[must_use]
    pub const fn new(version: VersionInput) -> Self {
        Self {
            version,
            body: None,
            resolved: None,
        }
    }

    /// Sets [`body`](Self::body).
    #[must_use]
    pub fn with_body(mut self, body: BodyInput) -> Self {
        self.body = Some(body);
        self
    }

    /// Sets [`resolved`](Self::resolved).
    #[must_use]
    pub const fn with_resolved(mut self, resolved: bool) -> Self {
        self.resolved = Some(resolved);
        self
    }
}

/// A label to add.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LabelInput {
    /// `global`, `my` or `team`.
    pub prefix: String,
    /// The label itself, without spaces.
    pub name: String,
}

impl LabelInput {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(prefix: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            name: name.into(),
        }
    }
}

impl From<&str> for LabelInput {
    /// A label everybody sees.
    fn from(name: &str) -> Self {
        Self::new("global", name)
    }
}

/// How to copy a page. What is not chosen is not copied.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CopyPage {
    /// Where the copy goes.
    pub destination: CopyDestination,
    /// The title of the copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_title: Option<String>,
    /// Whether to copy the attachments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_attachments: Option<bool>,
    /// Whether to copy the permissions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_permissions: Option<bool>,
    /// Whether to copy the properties.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_properties: Option<bool>,
    /// Whether to copy the labels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_labels: Option<bool>,
    /// Whether to copy the custom content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_custom_contents: Option<bool>,
}

impl CopyPage {
    /// Creates the request from its required members.
    #[must_use]
    pub const fn new(destination: CopyDestination) -> Self {
        Self {
            destination,
            page_title: None,
            copy_attachments: None,
            copy_permissions: None,
            copy_properties: None,
            copy_labels: None,
            copy_custom_contents: None,
        }
    }

    /// Sets [`page_title`](Self::page_title).
    #[must_use]
    pub fn with_page_title(mut self, page_title: impl Into<String>) -> Self {
        self.page_title = Some(page_title.into());
        self
    }

    /// Sets [`copy_attachments`](Self::copy_attachments).
    #[must_use]
    pub const fn with_copy_attachments(mut self, copy_attachments: bool) -> Self {
        self.copy_attachments = Some(copy_attachments);
        self
    }

    /// Sets [`copy_permissions`](Self::copy_permissions).
    #[must_use]
    pub const fn with_copy_permissions(mut self, copy_permissions: bool) -> Self {
        self.copy_permissions = Some(copy_permissions);
        self
    }

    /// Sets [`copy_properties`](Self::copy_properties).
    #[must_use]
    pub const fn with_copy_properties(mut self, copy_properties: bool) -> Self {
        self.copy_properties = Some(copy_properties);
        self
    }

    /// Sets [`copy_labels`](Self::copy_labels).
    #[must_use]
    pub const fn with_copy_labels(mut self, copy_labels: bool) -> Self {
        self.copy_labels = Some(copy_labels);
        self
    }

    /// Sets [`copy_custom_contents`](Self::copy_custom_contents).
    #[must_use]
    pub const fn with_copy_custom_contents(mut self, copy_custom_contents: bool) -> Self {
        self.copy_custom_contents = Some(copy_custom_contents);
        self
    }
}

/// How to copy a page with everything below it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CopyPageTree {
    /// Id of the page the copy goes under.
    pub destination_page_id: String,
    /// How to name the copies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title_options: Option<TitleOptions>,
    /// Whether to copy the pages below it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_descendants: Option<bool>,
    /// Whether to copy the attachments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_attachments: Option<bool>,
    /// Whether to copy the permissions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_permissions: Option<bool>,
    /// Whether to copy the properties.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_properties: Option<bool>,
    /// Whether to copy the labels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_labels: Option<bool>,
    /// Whether to copy the custom content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_custom_contents: Option<bool>,
}

impl CopyPageTree {
    /// Creates the request from its required members.
    #[must_use]
    pub fn new(destination_page_id: impl Into<String>) -> Self {
        Self {
            destination_page_id: destination_page_id.into(),
            title_options: None,
            copy_descendants: None,
            copy_attachments: None,
            copy_permissions: None,
            copy_properties: None,
            copy_labels: None,
            copy_custom_contents: None,
        }
    }

    /// Sets [`title_options`](Self::title_options).
    #[must_use]
    pub fn with_title_options(mut self, title_options: TitleOptions) -> Self {
        self.title_options = Some(title_options);
        self
    }

    /// Sets [`copy_descendants`](Self::copy_descendants).
    #[must_use]
    pub const fn with_copy_descendants(mut self, copy_descendants: bool) -> Self {
        self.copy_descendants = Some(copy_descendants);
        self
    }

    /// Sets [`copy_attachments`](Self::copy_attachments).
    #[must_use]
    pub const fn with_copy_attachments(mut self, copy_attachments: bool) -> Self {
        self.copy_attachments = Some(copy_attachments);
        self
    }

    /// Sets [`copy_permissions`](Self::copy_permissions).
    #[must_use]
    pub const fn with_copy_permissions(mut self, copy_permissions: bool) -> Self {
        self.copy_permissions = Some(copy_permissions);
        self
    }

    /// Sets [`copy_properties`](Self::copy_properties).
    #[must_use]
    pub const fn with_copy_properties(mut self, copy_properties: bool) -> Self {
        self.copy_properties = Some(copy_properties);
        self
    }

    /// Sets [`copy_labels`](Self::copy_labels).
    #[must_use]
    pub const fn with_copy_labels(mut self, copy_labels: bool) -> Self {
        self.copy_labels = Some(copy_labels);
        self
    }

    /// Sets [`copy_custom_contents`](Self::copy_custom_contents).
    #[must_use]
    pub const fn with_copy_custom_contents(mut self, copy_custom_contents: bool) -> Self {
        self.copy_custom_contents = Some(copy_custom_contents);
        self
    }
}

/// How to name copied pages. Titles have to differ within a space.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TitleOptions {
    /// Text to put in front of each title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Text to replace in each title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// What to replace it with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replace: Option<String>,
}

impl TitleOptions {
    /// A request that sets nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`prefix`](Self::prefix).
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Sets [`search`](Self::search).
    #[must_use]
    pub fn with_search(mut self, search: impl Into<String>) -> Self {
        self.search = Some(search.into());
        self
    }

    /// Sets [`replace`](Self::replace).
    #[must_use]
    pub fn with_replace(mut self, replace: impl Into<String>) -> Self {
        self.replace = Some(replace.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn wire(request: &impl Serialize) -> Value {
        serde_json::to_value(request).unwrap()
    }

    fn body() -> BodyInput {
        BodyInput::storage("<p>Hi</p>")
    }

    #[test]
    fn a_page_sends_its_members_and_its_options_apart() {
        let page = CreatePage::new("1")
            .with_status("draft")
            .with_title("Plan")
            .with_parent_id("2")
            .with_body(body())
            .with_subtype("live")
            .with_embedded(true)
            .with_private(false)
            .with_root_level(true);
        assert_eq!(
            wire(&page),
            json!({
                "spaceId": "1", "status": "draft", "title": "Plan", "parentId": "2",
                "body": {"representation": "storage", "value": "<p>Hi</p>"},
                "subtype": "live",
            })
        );
        assert_eq!(
            page.pairs(),
            [
                ("embedded", "true".to_string()),
                ("private", "false".to_string()),
                ("root-level", "true".to_string()),
            ]
        );
    }

    #[test]
    fn a_page_update_can_move_the_page_and_change_its_owner() {
        let update = UpdatePage::new("Plan", body(), VersionInput::new(3).with_message("moved"))
            .with_status("draft")
            .with_space_id("1")
            .with_parent_id("2")
            .with_owner_id("ada");
        assert_eq!(
            wire(&update),
            json!({
                "status": "draft", "title": "Plan", "spaceId": "1", "parentId": "2",
                "ownerId": "ada",
                "body": {"representation": "storage", "value": "<p>Hi</p>"},
                "version": {"number": 3, "message": "moved"},
            })
        );
    }

    #[test]
    fn blog_posts_send_their_date_in_the_body_and_privacy_in_the_query() {
        let post = CreateBlogPost::new("1")
            .with_status("draft")
            .with_title("News")
            .with_body(body())
            .with_created_at("2026-01-02T03:04:05Z")
            .with_private(true);
        assert_eq!(
            wire(&post),
            json!({
                "spaceId": "1", "status": "draft", "title": "News",
                "body": {"representation": "storage", "value": "<p>Hi</p>"},
                "createdAt": "2026-01-02T03:04:05Z",
            })
        );
        assert_eq!(post.pairs(), [("private", "true".to_string())]);

        let update = UpdateBlogPost::new("News", body(), VersionInput::new(2))
            .with_status("draft")
            .with_space_id("1")
            .with_created_at("2026-01-02T03:04:05Z");
        assert_eq!(
            wire(&update),
            json!({
                "status": "draft", "title": "News", "spaceId": "1",
                "body": {"representation": "storage", "value": "<p>Hi</p>"},
                "version": {"number": 2}, "createdAt": "2026-01-02T03:04:05Z",
            })
        );
    }

    #[test]
    fn custom_content_names_whichever_container_it_was_given() {
        let create = CreateCustomContent::new("ac:app:note", "Note", body())
            .with_status("current")
            .with_space_id("1")
            .with_page_id("2")
            .with_blog_post_id("3")
            .with_custom_content_id("4");
        let mut expected = json!({
            "type": "ac:app:note", "title": "Note", "status": "current",
            "body": {"representation": "storage", "value": "<p>Hi</p>"},
            "spaceId": "1", "pageId": "2", "blogPostId": "3", "customContentId": "4",
        });
        assert_eq!(wire(&create), expected);

        let update = UpdateCustomContent::new("ac:app:note", "Note", body(), VersionInput::new(5))
            .with_status("draft")
            .with_space_id("1")
            .with_page_id("2")
            .with_blog_post_id("3")
            .with_custom_content_id("4");
        expected["status"] = json!("draft");
        expected["version"] = json!({"number": 5});
        assert_eq!(wire(&update), expected);
    }

    #[test]
    fn tree_items_send_their_place_and_title() {
        assert_eq!(
            wire(
                &CreateFolder::new("1")
                    .with_title("Docs")
                    .with_parent_id("2")
            ),
            json!({"spaceId": "1", "title": "Docs", "parentId": "2"})
        );

        let whiteboard = CreateWhiteboard::new("1")
            .with_title("Ideas")
            .with_parent_id("2")
            .with_template_key("2x2-prioritization")
            .with_locale("en-US")
            .with_private(true);
        assert_eq!(
            wire(&whiteboard),
            json!({
                "spaceId": "1", "title": "Ideas", "parentId": "2",
                "templateKey": "2x2-prioritization", "locale": "en-US",
            })
        );
        assert_eq!(whiteboard.pairs(), [("private", "true".to_string())]);

        let database = CreateDatabase::new("1")
            .with_title("Assets")
            .with_parent_id("2")
            .with_private(true);
        assert_eq!(
            wire(&database),
            json!({"spaceId": "1", "title": "Assets", "parentId": "2"})
        );
        assert_eq!(database.pairs(), [("private", "true".to_string())]);

        assert_eq!(
            wire(
                &CreateSmartLink::new("1", "https://example.com")
                    .with_title("Site")
                    .with_parent_id("2")
            ),
            json!({
                "spaceId": "1", "embedUrl": "https://example.com",
                "title": "Site", "parentId": "2",
            })
        );
    }

    #[test]
    fn spaces_and_roles_send_every_member() {
        let space = CreateSpace::new("Docs")
            .with_key("DOCS")
            .with_alias("docs")
            .with_description(SpaceDescriptionInput::plain("All of it"))
            .with_role_assignments([
                RoleAssignmentInput::new(Principal::new("USER", "ada")).with_role_id("role-1")
            ])
            .with_copy_space_access_configuration(7)
            .with_create_private_space(false)
            .with_template_key("blank");
        assert_eq!(
            wire(&space),
            json!({
                "name": "Docs", "key": "DOCS", "alias": "docs",
                "description": {"value": "All of it", "representation": "plain"},
                "roleAssignments": [{
                    "principal": {"principalType": "USER", "principalId": "ada"},
                    "roleId": "role-1",
                }],
                "copySpaceAccessConfiguration": 7, "createPrivateSpace": false,
                "templateKey": "blank",
            })
        );

        let role = SpaceRoleInput::new("Reader", "Reads", ["read/space"])
            .with_anonymous_reassignment_role_id("a")
            .with_guest_reassignment_role_id("g");
        assert_eq!(
            wire(&role),
            json!({
                "name": "Reader", "description": "Reads", "spacePermissions": ["read/space"],
                "anonymousReassignmentRoleId": "a", "guestReassignmentRoleId": "g",
            })
        );
    }

    #[test]
    fn copies_say_what_goes_along() {
        let page = CopyPage::new(CopyDestination::ParentPage("9".into()))
            .with_page_title("Copy")
            .with_copy_attachments(true)
            .with_copy_permissions(false)
            .with_copy_properties(true)
            .with_copy_labels(false)
            .with_copy_custom_contents(true);
        assert_eq!(
            wire(&page),
            json!({
                "destination": {"type": "parent_page", "value": "9"}, "pageTitle": "Copy",
                "copyAttachments": true, "copyPermissions": false, "copyProperties": true,
                "copyLabels": false, "copyCustomContents": true,
            })
        );

        let tree = CopyPageTree::new("9")
            .with_title_options(
                TitleOptions::new()
                    .with_prefix("Old ")
                    .with_search("2025")
                    .with_replace("2026"),
            )
            .with_copy_descendants(true)
            .with_copy_attachments(false)
            .with_copy_permissions(true)
            .with_copy_properties(false)
            .with_copy_labels(true)
            .with_copy_custom_contents(false);
        assert_eq!(
            wire(&tree),
            json!({
                "destinationPageId": "9",
                "titleOptions": {"prefix": "Old ", "search": "2025", "replace": "2026"},
                "copyDescendants": true, "copyAttachments": false, "copyPermissions": true,
                "copyProperties": false, "copyLabels": true, "copyCustomContents": false,
            })
        );
    }

    #[test]
    fn an_inline_comment_update_can_resolve_and_rewrite() {
        let update = UpdateInlineComment::new(VersionInput::new(2))
            .with_body(BodyInput::wiki("*done*"))
            .with_resolved(true);
        assert_eq!(
            wire(&update),
            json!({
                "version": {"number": 2},
                "body": {"representation": "wiki", "value": "*done*"}, "resolved": true,
            })
        );
    }
}
