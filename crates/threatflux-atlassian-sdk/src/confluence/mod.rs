//! Confluence: pages, blog posts, comments, attachments and spaces.
//!
//! Reached through [`AtlassianClient::confluence`](crate::AtlassianClient::confluence).
//!
//! ```rust,no_run
//! use threatflux_atlassian_sdk::confluence::{
//!     BodyInput, ContentRef, CreatePage, PageOptions, PageQuery, SpaceQuery, UpdatePage,
//!     VersionInput,
//! };
//! use threatflux_atlassian_sdk::{AtlassianClient, AtlassianError};
//!
//! # async fn example() -> threatflux_atlassian_sdk::Result<()> {
//! let client = AtlassianClient::from_env()?;
//! let confluence = client.confluence();
//!
//! // Pages are created by space id, and people know the key.
//! let spaces = confluence
//!     .list_spaces(&SpaceQuery::new().with_keys(["DOCS"]))
//!     .await?;
//! let Some(space) = spaces.results.first() else {
//!     return Err(AtlassianError::validation("there is no DOCS space"));
//! };
//!
//! let page = confluence
//!     .create_page(
//!         &CreatePage::new(&space.id)
//!             .with_title("Release notes")
//!             .with_body(BodyInput::document("Nothing broke.\n\nMuch improved.")?),
//!     )
//!     .await?;
//!
//! // An update replaces the whole body and names the version it makes.
//! let current = confluence.get_page(&page.id, &PageOptions::new()).await?;
//! let number = current.version.and_then(|version| version.number).unwrap_or(1);
//! confluence
//!     .update_page(
//!         &page.id,
//!         &UpdatePage::new(
//!             "Release notes",
//!             BodyInput::storage("<p>Nothing broke at all.</p>"),
//!             VersionInput::new(number + 1),
//!         ),
//!     )
//!     .await?;
//! confluence
//!     .create_footer_comment(ContentRef::page(&page.id), &BodyInput::document("Done.")?)
//!     .await?;
//!
//! let mut query = PageQuery::new().with_space_id([&space.id]);
//! loop {
//!     let pages = confluence.list_pages(&query).await?;
//!     for page in &pages.results {
//!         println!("{}", page.title.as_deref().unwrap_or("(no title)"));
//!     }
//!     let Some(cursor) = pages.next_cursor() else {
//!         break;
//!     };
//!     query = query.with_cursor(cursor);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Two versions of the API
//!
//! Atlassian has replaced most of the first REST API with `/wiki/api/v2`, and this
//! module uses that wherever it can. What v2 does not have still goes to
//! `/wiki/rest/api`: search, uploads and downloads, adding and removing labels, moving
//! and copying pages, archiving, restoring versions, watches, content states,
//! conversions, and changing or deleting a space.
//!
//! These are Confluence Cloud routes. A Data Center deployment has the first API only.
//!
//! # Site
//!
//! A site URL serves Jira and Confluence, so the client that reads issues reads pages
//! as well. On the `api.atlassian.com` gateway the client addresses the Confluence
//! product by itself, and the token needs scopes for Confluence.

mod content;
mod model;
mod platform;
mod query;
mod request;
mod shared;
mod space;

pub use model::{
    AccessCheck, AssignedPrincipal, Attachment, AvailableContentStates, AvailableSpacePermission,
    BlogPost, Body, BodyValue, ChangedSpace, ClassificationLevel, Comment, CommentProperties,
    ConfluenceUser, ContentPermission, ContentProperty, ContentState, ContentStateReport,
    Conversion, CursorPage, CustomContent, Included, IncludedMeta, Label, LegacyContent, Like,
    LikeCount, Links, LongTask, LongTaskLinks, LongTaskRef, MovedPage, Operation, Page,
    PermittedOperations, Principal, ProfilePicture, RestoredVersion, RestrictionState, ResultPage,
    RoleAssignment, SearchResult, Space, SpaceDescription, SpaceIcon, SpaceOperation,
    SpacePermission, SpacePrincipal, SpaceProperty, SpaceRole, SpaceRoleMode, SpaceRoleTask, Task,
    TaskMessage, TreeEntry, TreeItem, Version, VersionContent,
};
pub use platform::{MAX_CONTENT_TYPES, MAX_PAGES_PER_ARCHIVE, MAX_USERS_PER_LOOKUP};
pub use query::{
    AllLabelsQuery, AttachmentOptions, AttachmentQuery, BlogPostQuery, CommentOptions,
    CommentQuery, ContentPermissionQuery, ContentSearchQuery, ConversionOptions,
    CustomContentOptions, CustomContentQuery, DescendantQuery, LabelContentQuery, LabelQuery,
    ListQuery, LongTaskQuery, PageOptions, PageQuery, PropertyQuery, RoleAssignmentQuery,
    SpaceOptions, SpacePageQuery, SpaceQuery, SpaceRoleQuery, TaskQuery, ThumbnailOptions,
    TreeItemOptions, UploadOptions, UserSearchQuery, VersionQuery,
};
pub use request::{
    BodyInput, ContentPermissionInput, ContentStateInput, CopyDestination, CopyPage, CopyPageTree,
    CreateBlogPost, CreateCustomContent, CreateDatabase, CreateFolder, CreatePage, CreateSmartLink,
    CreateSpace, CreateWhiteboard, LabelInput, MovePosition, PermissionRemoval,
    RoleAssignmentInput, SpaceDescriptionInput, SpaceRoleInput, TextSelection, TitleOptions,
    UpdateBlogPost, UpdateCustomContent, UpdateInlineComment, UpdatePage, UpdateSpace,
    VersionInput, WatchTarget,
};

use serde::Serialize;
use serde_json::{json, Value};

use crate::client::Transport;
use crate::error::{AtlassianError, Result};

/// A kind of content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContentKind {
    /// A page or live doc.
    Page,
    /// A blog post.
    BlogPost,
    /// Content of a type an app defined.
    CustomContent,
    /// A file on other content.
    Attachment,
    /// A folder in the page tree.
    Folder,
    /// A whiteboard.
    Whiteboard,
    /// A database.
    Database,
    /// A Smart Link in the page tree, which the API calls an embed.
    SmartLink,
    /// A comment below the content.
    FooterComment,
    /// A comment beside the text.
    InlineComment,
}

impl ContentKind {
    /// The path segment v2 lists this kind under.
    pub(crate) const fn segment(self) -> &'static str {
        match self {
            Self::Page => "pages",
            Self::BlogPost => "blogposts",
            Self::CustomContent => "custom-content",
            Self::Attachment => "attachments",
            Self::Folder => "folders",
            Self::Whiteboard => "whiteboards",
            Self::Database => "databases",
            Self::SmartLink => "embeds",
            Self::FooterComment => "footer-comments",
            Self::InlineComment => "inline-comments",
        }
    }

    /// What to call one of these in a message.
    const fn noun(self) -> &'static str {
        match self {
            Self::Page => "page",
            Self::BlogPost => "blog post",
            Self::CustomContent => "piece of custom content",
            Self::Attachment => "attachment",
            Self::Folder => "folder",
            Self::Whiteboard => "whiteboard",
            Self::Database => "database",
            Self::SmartLink => "Smart Link",
            Self::FooterComment => "footer comment",
            Self::InlineComment => "inline comment",
        }
    }
}

/// An item, by its kind and id.
///
/// Confluence has the same lists for most kinds of content, each below the path of the
/// kind, so the methods for them take one of these. A method refuses a kind that has no
/// such list before it sends anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentRef<'a> {
    kind: ContentKind,
    id: &'a str,
}

impl<'a> ContentRef<'a> {
    /// The item of this kind with this id.
    #[must_use]
    pub const fn new(kind: ContentKind, id: &'a str) -> Self {
        Self { kind, id }
    }

    /// The page with this id.
    #[must_use]
    pub const fn page(id: &'a str) -> Self {
        Self::new(ContentKind::Page, id)
    }

    /// The blog post with this id.
    #[must_use]
    pub const fn blog_post(id: &'a str) -> Self {
        Self::new(ContentKind::BlogPost, id)
    }

    /// The custom content with this id.
    #[must_use]
    pub const fn custom_content(id: &'a str) -> Self {
        Self::new(ContentKind::CustomContent, id)
    }

    /// The attachment with this id, such as `att456`.
    #[must_use]
    pub const fn attachment(id: &'a str) -> Self {
        Self::new(ContentKind::Attachment, id)
    }

    /// The folder with this id.
    #[must_use]
    pub const fn folder(id: &'a str) -> Self {
        Self::new(ContentKind::Folder, id)
    }

    /// The whiteboard with this id.
    #[must_use]
    pub const fn whiteboard(id: &'a str) -> Self {
        Self::new(ContentKind::Whiteboard, id)
    }

    /// The database with this id.
    #[must_use]
    pub const fn database(id: &'a str) -> Self {
        Self::new(ContentKind::Database, id)
    }

    /// The Smart Link with this id.
    #[must_use]
    pub const fn smart_link(id: &'a str) -> Self {
        Self::new(ContentKind::SmartLink, id)
    }

    /// The footer comment with this id.
    #[must_use]
    pub const fn footer_comment(id: &'a str) -> Self {
        Self::new(ContentKind::FooterComment, id)
    }

    /// The inline comment with this id.
    #[must_use]
    pub const fn inline_comment(id: &'a str) -> Self {
        Self::new(ContentKind::InlineComment, id)
    }

    /// The kind of the item.
    #[must_use]
    pub const fn kind(self) -> ContentKind {
        self.kind
    }

    /// The id of the item.
    #[must_use]
    pub const fn id(self) -> &'a str {
        self.id
    }

    /// The path segment the properties of the item are below, which both kinds of
    /// comment share.
    const fn property_segment(self) -> &'static str {
        match self.kind {
            ContentKind::FooterComment | ContentKind::InlineComment => "comments",
            kind => kind.segment(),
        }
    }

    /// The error for a call that this kind of content has no route for.
    fn refusal(self, what: &str) -> AtlassianError {
        AtlassianError::validation(format!(
            "Confluence has no {what} for a {}",
            self.kind.noun()
        ))
    }

    /// Refuses an item whose kind is not among `supported`.
    fn require(self, supported: &[ContentKind], what: &str) -> Result<()> {
        if supported.contains(&self.kind) {
            Ok(())
        } else {
            Err(self.refusal(what))
        }
    }

    /// The request member that puts a comment on the item.
    fn member(self) -> Result<&'static str> {
        match self.kind {
            ContentKind::Page => Ok("pageId"),
            ContentKind::BlogPost => Ok("blogPostId"),
            ContentKind::CustomContent => Ok("customContentId"),
            ContentKind::Attachment => Ok("attachmentId"),
            ContentKind::FooterComment | ContentKind::InlineComment => Ok("parentCommentId"),
            _ => Err(self.refusal("comments")),
        }
    }
}

/// The body of an update, which repeats the id that is in the path.
fn with_id(change: &impl Serialize, id: &str) -> Result<Value> {
    let mut body = serde_json::to_value(change)?;
    body["id"] = json!(id);
    Ok(body)
}

/// The body of a comment on the item that `member` names.
fn member(member: &str, id: &str, body: &BodyInput) -> Value {
    let mut request = json!({ "body": body });
    request[member] = json!(id);
    request
}

/// A query that switches one option on.
fn flag(name: &'static str) -> [(&'static str, String); 1] {
    [(name, "true".to_string())]
}

/// A query for custom content, which has to name the type.
fn with_type(
    mut pairs: Vec<(&'static str, String)>,
    content_type: &str,
) -> Vec<(&'static str, String)> {
    pairs.push(("type", content_type.to_string()));
    pairs
}

/// The Confluence endpoints, borrowed from an
/// [`AtlassianClient`](crate::AtlassianClient).
#[derive(Debug, Clone, Copy)]
pub struct Confluence<'a> {
    transport: &'a Transport,
}

impl<'a> Confluence<'a> {
    /// Borrows `transport` for the duration of a call.
    pub(crate) const fn new(transport: &'a Transport) -> Self {
        Self { transport }
    }
}
