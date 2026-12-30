//! What narrows, sorts and pages the Confluence lists, and what a read includes.

/// Options for an uploaded file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UploadOptions {
    /// Whether watchers are not told.
    pub minor_edit: Option<bool>,
    /// A note about the file.
    pub comment: Option<String>,
    /// `draft` if the file goes on a draft.
    pub status: Option<String>,
}

impl UploadOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`minor_edit`](Self::minor_edit).
    #[must_use]
    pub const fn with_minor_edit(mut self, minor_edit: bool) -> Self {
        self.minor_edit = Some(minor_edit);
        self
    }

    /// Sets [`comment`](Self::comment).
    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = Some(status.into());
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.status {
            pairs.push(("status", value.clone()));
        }
        pairs
    }
}

/// Options for a list of pages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PageQuery {
    /// Only these pages.
    pub id: Vec<String>,
    /// Only pages in these spaces, by id.
    pub space_id: Vec<String>,
    /// Only these statuses: `current`, `archived`, `trashed` or `deleted`. Confluence
    /// lists current and archived pages if none is given.
    pub status: Vec<String>,
    /// Only pages with this title.
    pub title: Option<String>,
    /// `live` for live docs, `page` for the rest.
    pub subtype: Option<String>,
    /// The representation to include: `storage` or `atlas_doc_format`.
    pub body_format: Option<String>,
    /// A field such as `title` or `modified-date`, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on, from
    /// [`CursorPage::next_cursor`](super::CursorPage::next_cursor).
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl PageQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`id`](Self::id).
    #[must_use]
    pub fn with_id(mut self, id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.id = id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.space_id = space_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.status = status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`subtype`](Self::subtype).
    #[must_use]
    pub fn with_subtype(mut self, subtype: impl Into<String>) -> Self {
        self.subtype = Some(subtype.into());
        self
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if !self.id.is_empty() {
            pairs.push(("id", self.id.join(",")));
        }
        if !self.space_id.is_empty() {
            pairs.push(("space-id", self.space_id.join(",")));
        }
        pairs.extend(self.status.iter().map(|value| ("status", value.clone())));
        if let Some(value) = &self.title {
            pairs.push(("title", value.clone()));
        }
        if let Some(value) = &self.subtype {
            pairs.push(("subtype", value.clone()));
        }
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for the pages of a space.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpacePageQuery {
    /// `root` for the top level only, or `all`.
    pub depth: Option<String>,
    /// Only these statuses: `current`, `archived`, `trashed` or `deleted`.
    pub status: Vec<String>,
    /// Only pages with this title.
    pub title: Option<String>,
    /// The representation to include: `storage` or `atlas_doc_format`.
    pub body_format: Option<String>,
    /// A field such as `title` or `modified-date`, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl SpacePageQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`depth`](Self::depth).
    #[must_use]
    pub fn with_depth(mut self, depth: impl Into<String>) -> Self {
        self.depth = Some(depth.into());
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.status = status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.depth {
            pairs.push(("depth", value.clone()));
        }
        pairs.extend(self.status.iter().map(|value| ("status", value.clone())));
        if let Some(value) = &self.title {
            pairs.push(("title", value.clone()));
        }
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of blog posts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlogPostQuery {
    /// Only these blog posts.
    pub id: Vec<String>,
    /// Only blog posts in these spaces, by id. A list for one space leaves this out.
    pub space_id: Vec<String>,
    /// Only these statuses: `current`, `trashed` or `deleted`.
    pub status: Vec<String>,
    /// Only blog posts with this title.
    pub title: Option<String>,
    /// The representation to include: `storage` or `atlas_doc_format`.
    pub body_format: Option<String>,
    /// A field such as `created-date`, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl BlogPostQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`id`](Self::id).
    #[must_use]
    pub fn with_id(mut self, id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.id = id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.space_id = space_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.status = status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`title`](Self::title).
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if !self.id.is_empty() {
            pairs.push(("id", self.id.join(",")));
        }
        if !self.space_id.is_empty() {
            pairs.push(("space-id", self.space_id.join(",")));
        }
        pairs.extend(self.status.iter().map(|value| ("status", value.clone())));
        if let Some(value) = &self.title {
            pairs.push(("title", value.clone()));
        }
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for the pages or blog posts with a label.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LabelContentQuery {
    /// Only those in these spaces, by id.
    pub space_id: Vec<String>,
    /// The representation to include: `storage` or `atlas_doc_format`.
    pub body_format: Option<String>,
    /// A field such as `created-date`, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl LabelContentQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.space_id = space_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if !self.space_id.is_empty() {
            pairs.push(("space-id", self.space_id.join(",")));
        }
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// What to read of a page or blog post.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PageOptions {
    /// The representation to include: `storage`, `atlas_doc_format`, `view`,
    /// `export_view`, `anonymous_export_view`, `styled_view` or `editor`.
    pub body_format: Option<String>,
    /// Whether to read the draft instead of what is published.
    pub get_draft: Option<bool>,
    /// Read it only if it has one of these statuses.
    pub status: Vec<String>,
    /// The version to read.
    pub version: Option<u64>,
    /// Whether to include the labels.
    pub include_labels: Option<bool>,
    /// Whether to include the properties.
    pub include_properties: Option<bool>,
    /// Whether to include what the caller may do.
    pub include_operations: Option<bool>,
    /// Whether to include who liked it.
    pub include_likes: Option<bool>,
    /// Whether to include the versions.
    pub include_versions: Option<bool>,
    /// Whether to include the current version. Confluence does unless this is `false`.
    pub include_version: Option<bool>,
    /// Whether to include if the caller starred it.
    pub include_favorited_by_current_user_status: Option<bool>,
    /// Whether to include the scripts and styles that the HTML needs.
    pub include_webresources: Option<bool>,
    /// Whether to include who worked on it.
    pub include_collaborators: Option<bool>,
}

impl PageOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`get_draft`](Self::get_draft).
    #[must_use]
    pub const fn with_get_draft(mut self, get_draft: bool) -> Self {
        self.get_draft = Some(get_draft);
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.status = status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`version`](Self::version).
    #[must_use]
    pub const fn with_version(mut self, version: u64) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets [`include_labels`](Self::include_labels).
    #[must_use]
    pub const fn with_include_labels(mut self, include_labels: bool) -> Self {
        self.include_labels = Some(include_labels);
        self
    }

    /// Sets [`include_properties`](Self::include_properties).
    #[must_use]
    pub const fn with_include_properties(mut self, include_properties: bool) -> Self {
        self.include_properties = Some(include_properties);
        self
    }

    /// Sets [`include_operations`](Self::include_operations).
    #[must_use]
    pub const fn with_include_operations(mut self, include_operations: bool) -> Self {
        self.include_operations = Some(include_operations);
        self
    }

    /// Sets [`include_likes`](Self::include_likes).
    #[must_use]
    pub const fn with_include_likes(mut self, include_likes: bool) -> Self {
        self.include_likes = Some(include_likes);
        self
    }

    /// Sets [`include_versions`](Self::include_versions).
    #[must_use]
    pub const fn with_include_versions(mut self, include_versions: bool) -> Self {
        self.include_versions = Some(include_versions);
        self
    }

    /// Sets [`include_version`](Self::include_version).
    #[must_use]
    pub const fn with_include_version(mut self, include_version: bool) -> Self {
        self.include_version = Some(include_version);
        self
    }

    /// Sets [`include_favorited_by_current_user_status`](Self::include_favorited_by_current_user_status).
    #[must_use]
    pub const fn with_include_favorited_by_current_user_status(
        mut self,
        include_favorited_by_current_user_status: bool,
    ) -> Self {
        self.include_favorited_by_current_user_status =
            Some(include_favorited_by_current_user_status);
        self
    }

    /// Sets [`include_webresources`](Self::include_webresources).
    #[must_use]
    pub const fn with_include_webresources(mut self, include_webresources: bool) -> Self {
        self.include_webresources = Some(include_webresources);
        self
    }

    /// Sets [`include_collaborators`](Self::include_collaborators).
    #[must_use]
    pub const fn with_include_collaborators(mut self, include_collaborators: bool) -> Self {
        self.include_collaborators = Some(include_collaborators);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = self.get_draft {
            pairs.push(("get-draft", value.to_string()));
        }
        pairs.extend(self.status.iter().map(|value| ("status", value.clone())));
        if let Some(value) = self.version {
            pairs.push(("version", value.to_string()));
        }
        if let Some(value) = self.include_labels {
            pairs.push(("include-labels", value.to_string()));
        }
        if let Some(value) = self.include_properties {
            pairs.push(("include-properties", value.to_string()));
        }
        if let Some(value) = self.include_operations {
            pairs.push(("include-operations", value.to_string()));
        }
        if let Some(value) = self.include_likes {
            pairs.push(("include-likes", value.to_string()));
        }
        if let Some(value) = self.include_versions {
            pairs.push(("include-versions", value.to_string()));
        }
        if let Some(value) = self.include_version {
            pairs.push(("include-version", value.to_string()));
        }
        if let Some(value) = self.include_favorited_by_current_user_status {
            pairs.push((
                "include-favorited-by-current-user-status",
                value.to_string(),
            ));
        }
        if let Some(value) = self.include_webresources {
            pairs.push(("include-webresources", value.to_string()));
        }
        if let Some(value) = self.include_collaborators {
            pairs.push(("include-collaborators", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of custom content.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CustomContentQuery {
    /// Only these. A list for one page, blog post or space leaves this out.
    pub id: Vec<String>,
    /// Only those in these spaces, by id. A list for one page, blog post or space
    /// leaves this out.
    pub space_id: Vec<String>,
    /// The representation to include: `raw`, `storage` or `atlas_doc_format`.
    pub body_format: Option<String>,
    /// A field such as `title`, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl CustomContentQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`id`](Self::id).
    #[must_use]
    pub fn with_id(mut self, id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.id = id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.space_id = space_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if !self.id.is_empty() {
            pairs.push(("id", self.id.join(",")));
        }
        if !self.space_id.is_empty() {
            pairs.push(("space-id", self.space_id.join(",")));
        }
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// What to read of custom content.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CustomContentOptions {
    /// The representation to include, such as `raw`, `storage` or `view`.
    pub body_format: Option<String>,
    /// The version to read.
    pub version: Option<u64>,
    /// Whether to include the labels.
    pub include_labels: Option<bool>,
    /// Whether to include the properties.
    pub include_properties: Option<bool>,
    /// Whether to include what the caller may do.
    pub include_operations: Option<bool>,
    /// Whether to include the versions.
    pub include_versions: Option<bool>,
    /// Whether to include the current version. Confluence does unless this is `false`.
    pub include_version: Option<bool>,
    /// Whether to include who worked on it.
    pub include_collaborators: Option<bool>,
}

impl CustomContentOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`version`](Self::version).
    #[must_use]
    pub const fn with_version(mut self, version: u64) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets [`include_labels`](Self::include_labels).
    #[must_use]
    pub const fn with_include_labels(mut self, include_labels: bool) -> Self {
        self.include_labels = Some(include_labels);
        self
    }

    /// Sets [`include_properties`](Self::include_properties).
    #[must_use]
    pub const fn with_include_properties(mut self, include_properties: bool) -> Self {
        self.include_properties = Some(include_properties);
        self
    }

    /// Sets [`include_operations`](Self::include_operations).
    #[must_use]
    pub const fn with_include_operations(mut self, include_operations: bool) -> Self {
        self.include_operations = Some(include_operations);
        self
    }

    /// Sets [`include_versions`](Self::include_versions).
    #[must_use]
    pub const fn with_include_versions(mut self, include_versions: bool) -> Self {
        self.include_versions = Some(include_versions);
        self
    }

    /// Sets [`include_version`](Self::include_version).
    #[must_use]
    pub const fn with_include_version(mut self, include_version: bool) -> Self {
        self.include_version = Some(include_version);
        self
    }

    /// Sets [`include_collaborators`](Self::include_collaborators).
    #[must_use]
    pub const fn with_include_collaborators(mut self, include_collaborators: bool) -> Self {
        self.include_collaborators = Some(include_collaborators);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = self.version {
            pairs.push(("version", value.to_string()));
        }
        if let Some(value) = self.include_labels {
            pairs.push(("include-labels", value.to_string()));
        }
        if let Some(value) = self.include_properties {
            pairs.push(("include-properties", value.to_string()));
        }
        if let Some(value) = self.include_operations {
            pairs.push(("include-operations", value.to_string()));
        }
        if let Some(value) = self.include_versions {
            pairs.push(("include-versions", value.to_string()));
        }
        if let Some(value) = self.include_version {
            pairs.push(("include-version", value.to_string()));
        }
        if let Some(value) = self.include_collaborators {
            pairs.push(("include-collaborators", value.to_string()));
        }
        pairs
    }
}

/// What to read of a folder, whiteboard, database or Smart Link.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TreeItemOptions {
    /// Whether to include who worked on it.
    pub include_collaborators: Option<bool>,
    /// Whether to include what is directly below it.
    pub include_direct_children: Option<bool>,
    /// Whether to include what the caller may do.
    pub include_operations: Option<bool>,
    /// Whether to include the properties.
    pub include_properties: Option<bool>,
}

impl TreeItemOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`include_collaborators`](Self::include_collaborators).
    #[must_use]
    pub const fn with_include_collaborators(mut self, include_collaborators: bool) -> Self {
        self.include_collaborators = Some(include_collaborators);
        self
    }

    /// Sets [`include_direct_children`](Self::include_direct_children).
    #[must_use]
    pub const fn with_include_direct_children(mut self, include_direct_children: bool) -> Self {
        self.include_direct_children = Some(include_direct_children);
        self
    }

    /// Sets [`include_operations`](Self::include_operations).
    #[must_use]
    pub const fn with_include_operations(mut self, include_operations: bool) -> Self {
        self.include_operations = Some(include_operations);
        self
    }

    /// Sets [`include_properties`](Self::include_properties).
    #[must_use]
    pub const fn with_include_properties(mut self, include_properties: bool) -> Self {
        self.include_properties = Some(include_properties);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.include_collaborators {
            pairs.push(("include-collaborators", value.to_string()));
        }
        if let Some(value) = self.include_direct_children {
            pairs.push(("include-direct-children", value.to_string()));
        }
        if let Some(value) = self.include_operations {
            pairs.push(("include-operations", value.to_string()));
        }
        if let Some(value) = self.include_properties {
            pairs.push(("include-properties", value.to_string()));
        }
        pairs
    }
}

/// Options for a list that takes no filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListQuery {
    /// The field to sort by, with `-` in front to reverse it. Not every list can be
    /// sorted.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl ListQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of descendants.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DescendantQuery {
    /// How many levels to go down, from 1 to 10. Confluence goes down 2 if it is not
    /// given.
    pub depth: Option<u32>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl DescendantQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`depth`](Self::depth).
    #[must_use]
    pub const fn with_depth(mut self, depth: u32) -> Self {
        self.depth = Some(depth);
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.depth {
            pairs.push(("depth", value.to_string()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of versions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VersionQuery {
    /// The representation to include: `storage` or `atlas_doc_format`. Attachments have
    /// none. With one, a page holds at most 50 versions.
    pub body_format: Option<String>,
    /// `modified-date` or `-modified-date`.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl VersionQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of properties.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PropertyQuery {
    /// Only the property with this key.
    pub key: Option<String>,
    /// `key` or `-key`. Properties of a space cannot be sorted.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl PropertyQuery {
    /// Options that send no parameter.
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

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.key {
            pairs.push(("key", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of attachments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttachmentQuery {
    /// Only these statuses: `current`, `archived` or `trashed`.
    pub status: Vec<String>,
    /// Only files of this media type.
    pub media_type: Option<String>,
    /// Only files with this name.
    pub filename: Option<String>,
    /// `created-date` or `modified-date`, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl AttachmentQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.status = status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`media_type`](Self::media_type).
    #[must_use]
    pub fn with_media_type(mut self, media_type: impl Into<String>) -> Self {
        self.media_type = Some(media_type.into());
        self
    }

    /// Sets [`filename`](Self::filename).
    #[must_use]
    pub fn with_filename(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        pairs.extend(self.status.iter().map(|value| ("status", value.clone())));
        if let Some(value) = &self.media_type {
            pairs.push(("mediaType", value.clone()));
        }
        if let Some(value) = &self.filename {
            pairs.push(("filename", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// What to read of an attachment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttachmentOptions {
    /// The version to read.
    pub version: Option<u64>,
    /// Whether to include the labels.
    pub include_labels: Option<bool>,
    /// Whether to include the properties.
    pub include_properties: Option<bool>,
    /// Whether to include what the caller may do.
    pub include_operations: Option<bool>,
    /// Whether to include the versions.
    pub include_versions: Option<bool>,
    /// Whether to include the current version. Confluence does unless this is `false`.
    pub include_version: Option<bool>,
    /// Whether to include who worked on it.
    pub include_collaborators: Option<bool>,
}

impl AttachmentOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`version`](Self::version).
    #[must_use]
    pub const fn with_version(mut self, version: u64) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets [`include_labels`](Self::include_labels).
    #[must_use]
    pub const fn with_include_labels(mut self, include_labels: bool) -> Self {
        self.include_labels = Some(include_labels);
        self
    }

    /// Sets [`include_properties`](Self::include_properties).
    #[must_use]
    pub const fn with_include_properties(mut self, include_properties: bool) -> Self {
        self.include_properties = Some(include_properties);
        self
    }

    /// Sets [`include_operations`](Self::include_operations).
    #[must_use]
    pub const fn with_include_operations(mut self, include_operations: bool) -> Self {
        self.include_operations = Some(include_operations);
        self
    }

    /// Sets [`include_versions`](Self::include_versions).
    #[must_use]
    pub const fn with_include_versions(mut self, include_versions: bool) -> Self {
        self.include_versions = Some(include_versions);
        self
    }

    /// Sets [`include_version`](Self::include_version).
    #[must_use]
    pub const fn with_include_version(mut self, include_version: bool) -> Self {
        self.include_version = Some(include_version);
        self
    }

    /// Sets [`include_collaborators`](Self::include_collaborators).
    #[must_use]
    pub const fn with_include_collaborators(mut self, include_collaborators: bool) -> Self {
        self.include_collaborators = Some(include_collaborators);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.version {
            pairs.push(("version", value.to_string()));
        }
        if let Some(value) = self.include_labels {
            pairs.push(("include-labels", value.to_string()));
        }
        if let Some(value) = self.include_properties {
            pairs.push(("include-properties", value.to_string()));
        }
        if let Some(value) = self.include_operations {
            pairs.push(("include-operations", value.to_string()));
        }
        if let Some(value) = self.include_versions {
            pairs.push(("include-versions", value.to_string()));
        }
        if let Some(value) = self.include_version {
            pairs.push(("include-version", value.to_string()));
        }
        if let Some(value) = self.include_collaborators {
            pairs.push(("include-collaborators", value.to_string()));
        }
        pairs
    }
}

/// The size of a thumbnail.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ThumbnailOptions {
    /// The version of the attachment.
    pub version: Option<u64>,
    /// Width in pixels.
    pub width: Option<u32>,
    /// Height in pixels.
    pub height: Option<u32>,
}

impl ThumbnailOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`version`](Self::version).
    #[must_use]
    pub const fn with_version(mut self, version: u64) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets [`width`](Self::width).
    #[must_use]
    pub const fn with_width(mut self, width: u32) -> Self {
        self.width = Some(width);
        self
    }

    /// Sets [`height`](Self::height).
    #[must_use]
    pub const fn with_height(mut self, height: u32) -> Self {
        self.height = Some(height);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = self.version {
            pairs.push(("version", value.to_string()));
        }
        if let Some(value) = self.width {
            pairs.push(("width", value.to_string()));
        }
        if let Some(value) = self.height {
            pairs.push(("height", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of comments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommentQuery {
    /// The representation to include: `storage` or `atlas_doc_format`.
    pub body_format: Option<String>,
    /// Only these statuses, for the comments on one page or blog post.
    pub status: Vec<String>,
    /// Only `open`, `resolved`, `reopened` or `dangling` ones, for the inline comments
    /// on one page or blog post.
    pub resolution_status: Vec<String>,
    /// `created-date` or `modified-date`, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl CommentQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.status = status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`resolution_status`](Self::resolution_status).
    #[must_use]
    pub fn with_resolution_status(
        mut self,
        resolution_status: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.resolution_status = resolution_status.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        pairs.extend(self.status.iter().map(|value| ("status", value.clone())));
        pairs.extend(
            self.resolution_status
                .iter()
                .map(|value| ("resolution-status", value.clone())),
        );
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// What to read of a comment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommentOptions {
    /// The representation to include, such as `storage` or `view`.
    pub body_format: Option<String>,
    /// The version to read.
    pub version: Option<u64>,
    /// Whether to include the properties.
    pub include_properties: Option<bool>,
    /// Whether to include what the caller may do.
    pub include_operations: Option<bool>,
    /// Whether to include who liked it.
    pub include_likes: Option<bool>,
    /// Whether to include the versions.
    pub include_versions: Option<bool>,
    /// Whether to include the current version. Confluence does unless this is `false`.
    pub include_version: Option<bool>,
}

impl CommentOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`version`](Self::version).
    #[must_use]
    pub const fn with_version(mut self, version: u64) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets [`include_properties`](Self::include_properties).
    #[must_use]
    pub const fn with_include_properties(mut self, include_properties: bool) -> Self {
        self.include_properties = Some(include_properties);
        self
    }

    /// Sets [`include_operations`](Self::include_operations).
    #[must_use]
    pub const fn with_include_operations(mut self, include_operations: bool) -> Self {
        self.include_operations = Some(include_operations);
        self
    }

    /// Sets [`include_likes`](Self::include_likes).
    #[must_use]
    pub const fn with_include_likes(mut self, include_likes: bool) -> Self {
        self.include_likes = Some(include_likes);
        self
    }

    /// Sets [`include_versions`](Self::include_versions).
    #[must_use]
    pub const fn with_include_versions(mut self, include_versions: bool) -> Self {
        self.include_versions = Some(include_versions);
        self
    }

    /// Sets [`include_version`](Self::include_version).
    #[must_use]
    pub const fn with_include_version(mut self, include_version: bool) -> Self {
        self.include_version = Some(include_version);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = self.version {
            pairs.push(("version", value.to_string()));
        }
        if let Some(value) = self.include_properties {
            pairs.push(("include-properties", value.to_string()));
        }
        if let Some(value) = self.include_operations {
            pairs.push(("include-operations", value.to_string()));
        }
        if let Some(value) = self.include_likes {
            pairs.push(("include-likes", value.to_string()));
        }
        if let Some(value) = self.include_versions {
            pairs.push(("include-versions", value.to_string()));
        }
        if let Some(value) = self.include_version {
            pairs.push(("include-version", value.to_string()));
        }
        pairs
    }
}

/// Options for the labels of an item or a space.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LabelQuery {
    /// Only labels with this prefix: `global`, `my`, `team` or `system`.
    pub prefix: Option<String>,
    /// The field to sort by, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl LabelQuery {
    /// Options that send no parameter.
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

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.prefix {
            pairs.push(("prefix", value.clone()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of all labels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AllLabelsQuery {
    /// Only these labels, by id.
    pub label_id: Vec<String>,
    /// Only labels with these prefixes.
    pub prefix: Vec<String>,
    /// The field to sort by, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl AllLabelsQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`label_id`](Self::label_id).
    #[must_use]
    pub fn with_label_id(mut self, label_id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.label_id = label_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`prefix`](Self::prefix).
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.prefix = prefix.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if !self.label_id.is_empty() {
            pairs.push(("label-id", self.label_id.join(",")));
        }
        if !self.prefix.is_empty() {
            pairs.push(("prefix", self.prefix.join(",")));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of spaces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpaceQuery {
    /// Only these spaces, by id.
    pub ids: Vec<String>,
    /// Only these spaces, by key.
    pub keys: Vec<String>,
    /// Only spaces of this type, such as `global` or `personal`.
    pub space_type: Option<String>,
    /// `current` or `archived`.
    pub status: Option<String>,
    /// Only spaces with these labels.
    pub labels: Vec<String>,
    /// Only spaces this account starred.
    pub favorited_by: Option<String>,
    /// Only spaces this account did not star.
    pub not_favorited_by: Option<String>,
    /// The form of the description to include: `plain` or `view`.
    pub description_format: Option<String>,
    /// Whether to include the icon.
    pub include_icon: Option<bool>,
    /// `id`, `key` or `name`, with `-` in front to reverse it.
    pub sort: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl SpaceQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`ids`](Self::ids).
    #[must_use]
    pub fn with_ids(mut self, ids: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.ids = ids.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`keys`](Self::keys).
    #[must_use]
    pub fn with_keys(mut self, keys: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.keys = keys.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`space_type`](Self::space_type).
    #[must_use]
    pub fn with_space_type(mut self, space_type: impl Into<String>) -> Self {
        self.space_type = Some(space_type.into());
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = Some(status.into());
        self
    }

    /// Sets [`labels`](Self::labels).
    #[must_use]
    pub fn with_labels(mut self, labels: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.labels = labels.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`favorited_by`](Self::favorited_by).
    #[must_use]
    pub fn with_favorited_by(mut self, favorited_by: impl Into<String>) -> Self {
        self.favorited_by = Some(favorited_by.into());
        self
    }

    /// Sets [`not_favorited_by`](Self::not_favorited_by).
    #[must_use]
    pub fn with_not_favorited_by(mut self, not_favorited_by: impl Into<String>) -> Self {
        self.not_favorited_by = Some(not_favorited_by.into());
        self
    }

    /// Sets [`description_format`](Self::description_format).
    #[must_use]
    pub fn with_description_format(mut self, description_format: impl Into<String>) -> Self {
        self.description_format = Some(description_format.into());
        self
    }

    /// Sets [`include_icon`](Self::include_icon).
    #[must_use]
    pub const fn with_include_icon(mut self, include_icon: bool) -> Self {
        self.include_icon = Some(include_icon);
        self
    }

    /// Sets [`sort`](Self::sort).
    #[must_use]
    pub fn with_sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if !self.ids.is_empty() {
            pairs.push(("ids", self.ids.join(",")));
        }
        if !self.keys.is_empty() {
            pairs.push(("keys", self.keys.join(",")));
        }
        if let Some(value) = &self.space_type {
            pairs.push(("type", value.clone()));
        }
        if let Some(value) = &self.status {
            pairs.push(("status", value.clone()));
        }
        if !self.labels.is_empty() {
            pairs.push(("labels", self.labels.join(",")));
        }
        if let Some(value) = &self.favorited_by {
            pairs.push(("favorited-by", value.clone()));
        }
        if let Some(value) = &self.not_favorited_by {
            pairs.push(("not-favorited-by", value.clone()));
        }
        if let Some(value) = &self.description_format {
            pairs.push(("description-format", value.clone()));
        }
        if let Some(value) = self.include_icon {
            pairs.push(("include-icon", value.to_string()));
        }
        if let Some(value) = &self.sort {
            pairs.push(("sort", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// What to read of a space.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpaceOptions {
    /// The form of the description to include: `plain` or `view`.
    pub description_format: Option<String>,
    /// Whether to include the icon.
    pub include_icon: Option<bool>,
    /// Whether to include what the caller may do.
    pub include_operations: Option<bool>,
    /// Whether to include the properties.
    pub include_properties: Option<bool>,
    /// Whether to include who may do what.
    pub include_permissions: Option<bool>,
    /// Whether to include who has which role.
    pub include_role_assignments: Option<bool>,
    /// Whether to include the labels.
    pub include_labels: Option<bool>,
}

impl SpaceOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`description_format`](Self::description_format).
    #[must_use]
    pub fn with_description_format(mut self, description_format: impl Into<String>) -> Self {
        self.description_format = Some(description_format.into());
        self
    }

    /// Sets [`include_icon`](Self::include_icon).
    #[must_use]
    pub const fn with_include_icon(mut self, include_icon: bool) -> Self {
        self.include_icon = Some(include_icon);
        self
    }

    /// Sets [`include_operations`](Self::include_operations).
    #[must_use]
    pub const fn with_include_operations(mut self, include_operations: bool) -> Self {
        self.include_operations = Some(include_operations);
        self
    }

    /// Sets [`include_properties`](Self::include_properties).
    #[must_use]
    pub const fn with_include_properties(mut self, include_properties: bool) -> Self {
        self.include_properties = Some(include_properties);
        self
    }

    /// Sets [`include_permissions`](Self::include_permissions).
    #[must_use]
    pub const fn with_include_permissions(mut self, include_permissions: bool) -> Self {
        self.include_permissions = Some(include_permissions);
        self
    }

    /// Sets [`include_role_assignments`](Self::include_role_assignments).
    #[must_use]
    pub const fn with_include_role_assignments(mut self, include_role_assignments: bool) -> Self {
        self.include_role_assignments = Some(include_role_assignments);
        self
    }

    /// Sets [`include_labels`](Self::include_labels).
    #[must_use]
    pub const fn with_include_labels(mut self, include_labels: bool) -> Self {
        self.include_labels = Some(include_labels);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.description_format {
            pairs.push(("description-format", value.clone()));
        }
        if let Some(value) = self.include_icon {
            pairs.push(("include-icon", value.to_string()));
        }
        if let Some(value) = self.include_operations {
            pairs.push(("include-operations", value.to_string()));
        }
        if let Some(value) = self.include_properties {
            pairs.push(("include-properties", value.to_string()));
        }
        if let Some(value) = self.include_permissions {
            pairs.push(("include-permissions", value.to_string()));
        }
        if let Some(value) = self.include_role_assignments {
            pairs.push(("include-role-assignments", value.to_string()));
        }
        if let Some(value) = self.include_labels {
            pairs.push(("include-labels", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of space roles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpaceRoleQuery {
    /// Only roles in use in this space.
    pub space_id: Option<String>,
    /// `SYSTEM` or `CUSTOM`.
    pub role_type: Option<String>,
    /// Only roles of this user, group or access class.
    pub principal_id: Option<String>,
    /// `USER`, `GROUP` or `ACCESS_CLASS`.
    pub principal_type: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size.
    pub limit: Option<u32>,
}

impl SpaceRoleQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl Into<String>) -> Self {
        self.space_id = Some(space_id.into());
        self
    }

    /// Sets [`role_type`](Self::role_type).
    #[must_use]
    pub fn with_role_type(mut self, role_type: impl Into<String>) -> Self {
        self.role_type = Some(role_type.into());
        self
    }

    /// Sets [`principal_id`](Self::principal_id).
    #[must_use]
    pub fn with_principal_id(mut self, principal_id: impl Into<String>) -> Self {
        self.principal_id = Some(principal_id.into());
        self
    }

    /// Sets [`principal_type`](Self::principal_type).
    #[must_use]
    pub fn with_principal_type(mut self, principal_type: impl Into<String>) -> Self {
        self.principal_type = Some(principal_type.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.space_id {
            pairs.push(("space-id", value.clone()));
        }
        if let Some(value) = &self.role_type {
            pairs.push(("role-type", value.clone()));
        }
        if let Some(value) = &self.principal_id {
            pairs.push(("principal-id", value.clone()));
        }
        if let Some(value) = &self.principal_type {
            pairs.push(("principal-type", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of role assignments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RoleAssignmentQuery {
    /// Only this role.
    pub role_id: Option<String>,
    /// `SYSTEM` or `CUSTOM`.
    pub role_type: Option<String>,
    /// Only this user, group or access class.
    pub principal_id: Option<String>,
    /// `USER`, `GROUP` or `ACCESS_CLASS`.
    pub principal_type: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size.
    pub limit: Option<u32>,
}

impl RoleAssignmentQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`role_id`](Self::role_id).
    #[must_use]
    pub fn with_role_id(mut self, role_id: impl Into<String>) -> Self {
        self.role_id = Some(role_id.into());
        self
    }

    /// Sets [`role_type`](Self::role_type).
    #[must_use]
    pub fn with_role_type(mut self, role_type: impl Into<String>) -> Self {
        self.role_type = Some(role_type.into());
        self
    }

    /// Sets [`principal_id`](Self::principal_id).
    #[must_use]
    pub fn with_principal_id(mut self, principal_id: impl Into<String>) -> Self {
        self.principal_id = Some(principal_id.into());
        self
    }

    /// Sets [`principal_type`](Self::principal_type).
    #[must_use]
    pub fn with_principal_type(mut self, principal_type: impl Into<String>) -> Self {
        self.principal_type = Some(principal_type.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.role_id {
            pairs.push(("role-id", value.clone()));
        }
        if let Some(value) = &self.role_type {
            pairs.push(("role-type", value.clone()));
        }
        if let Some(value) = &self.principal_id {
            pairs.push(("principal-id", value.clone()));
        }
        if let Some(value) = &self.principal_type {
            pairs.push(("principal-type", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of content permissions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContentPermissionQuery {
    /// `read` or `update`.
    pub operation: Option<String>,
    /// `user` or `group`.
    pub principal_type: Option<String>,
    /// Only this user or group.
    pub principal_id: Option<String>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl ContentPermissionQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`operation`](Self::operation).
    #[must_use]
    pub fn with_operation(mut self, operation: impl Into<String>) -> Self {
        self.operation = Some(operation.into());
        self
    }

    /// Sets [`principal_type`](Self::principal_type).
    #[must_use]
    pub fn with_principal_type(mut self, principal_type: impl Into<String>) -> Self {
        self.principal_type = Some(principal_type.into());
        self
    }

    /// Sets [`principal_id`](Self::principal_id).
    #[must_use]
    pub fn with_principal_id(mut self, principal_id: impl Into<String>) -> Self {
        self.principal_id = Some(principal_id.into());
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.operation {
            pairs.push(("operation", value.clone()));
        }
        if let Some(value) = &self.principal_type {
            pairs.push(("principal-type", value.clone()));
        }
        if let Some(value) = &self.principal_id {
            pairs.push(("principal-id", value.clone()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a list of tasks. Times are milliseconds since 1970.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TaskQuery {
    /// The representation to include: `storage` or `atlas_doc_format`.
    pub body_format: Option<String>,
    /// Whether to include tasks without text. Confluence does unless this is `false`.
    pub include_blank_tasks: Option<bool>,
    /// `complete` or `incomplete`.
    pub status: Option<String>,
    /// Only these tasks.
    pub task_id: Vec<String>,
    /// Only tasks in these spaces, by id.
    pub space_id: Vec<String>,
    /// Only tasks on these pages.
    pub page_id: Vec<String>,
    /// Only tasks on these blog posts.
    pub blogpost_id: Vec<String>,
    /// Only tasks these accounts made.
    pub created_by: Vec<String>,
    /// Only tasks these accounts have to do.
    pub assigned_to: Vec<String>,
    /// Only tasks these accounts ticked.
    pub completed_by: Vec<String>,
    /// Made at this time or later.
    pub created_at_from: Option<u64>,
    /// Made at this time or earlier.
    pub created_at_to: Option<u64>,
    /// Due at this time or later.
    pub due_at_from: Option<u64>,
    /// Due at this time or earlier.
    pub due_at_to: Option<u64>,
    /// Ticked at this time or later.
    pub completed_at_from: Option<u64>,
    /// Ticked at this time or earlier.
    pub completed_at_to: Option<u64>,
    /// Where to go on.
    pub cursor: Option<String>,
    /// The page size, at most 250.
    pub limit: Option<u32>,
}

impl TaskQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`body_format`](Self::body_format).
    #[must_use]
    pub fn with_body_format(mut self, body_format: impl Into<String>) -> Self {
        self.body_format = Some(body_format.into());
        self
    }

    /// Sets [`include_blank_tasks`](Self::include_blank_tasks).
    #[must_use]
    pub const fn with_include_blank_tasks(mut self, include_blank_tasks: bool) -> Self {
        self.include_blank_tasks = Some(include_blank_tasks);
        self
    }

    /// Sets [`status`](Self::status).
    #[must_use]
    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = Some(status.into());
        self
    }

    /// Sets [`task_id`](Self::task_id).
    #[must_use]
    pub fn with_task_id(mut self, task_id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.task_id = task_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`space_id`](Self::space_id).
    #[must_use]
    pub fn with_space_id(mut self, space_id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.space_id = space_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`page_id`](Self::page_id).
    #[must_use]
    pub fn with_page_id(mut self, page_id: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.page_id = page_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`blogpost_id`](Self::blogpost_id).
    #[must_use]
    pub fn with_blogpost_id(
        mut self,
        blogpost_id: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.blogpost_id = blogpost_id.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`created_by`](Self::created_by).
    #[must_use]
    pub fn with_created_by(
        mut self,
        created_by: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.created_by = created_by.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`assigned_to`](Self::assigned_to).
    #[must_use]
    pub fn with_assigned_to(
        mut self,
        assigned_to: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.assigned_to = assigned_to.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`completed_by`](Self::completed_by).
    #[must_use]
    pub fn with_completed_by(
        mut self,
        completed_by: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.completed_by = completed_by.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`created_at_from`](Self::created_at_from).
    #[must_use]
    pub const fn with_created_at_from(mut self, created_at_from: u64) -> Self {
        self.created_at_from = Some(created_at_from);
        self
    }

    /// Sets [`created_at_to`](Self::created_at_to).
    #[must_use]
    pub const fn with_created_at_to(mut self, created_at_to: u64) -> Self {
        self.created_at_to = Some(created_at_to);
        self
    }

    /// Sets [`due_at_from`](Self::due_at_from).
    #[must_use]
    pub const fn with_due_at_from(mut self, due_at_from: u64) -> Self {
        self.due_at_from = Some(due_at_from);
        self
    }

    /// Sets [`due_at_to`](Self::due_at_to).
    #[must_use]
    pub const fn with_due_at_to(mut self, due_at_to: u64) -> Self {
        self.due_at_to = Some(due_at_to);
        self
    }

    /// Sets [`completed_at_from`](Self::completed_at_from).
    #[must_use]
    pub const fn with_completed_at_from(mut self, completed_at_from: u64) -> Self {
        self.completed_at_from = Some(completed_at_from);
        self
    }

    /// Sets [`completed_at_to`](Self::completed_at_to).
    #[must_use]
    pub const fn with_completed_at_to(mut self, completed_at_to: u64) -> Self {
        self.completed_at_to = Some(completed_at_to);
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.body_format {
            pairs.push(("body-format", value.clone()));
        }
        if let Some(value) = self.include_blank_tasks {
            pairs.push(("include-blank-tasks", value.to_string()));
        }
        if let Some(value) = &self.status {
            pairs.push(("status", value.clone()));
        }
        pairs.extend(self.task_id.iter().map(|value| ("task-id", value.clone())));
        pairs.extend(
            self.space_id
                .iter()
                .map(|value| ("space-id", value.clone())),
        );
        pairs.extend(self.page_id.iter().map(|value| ("page-id", value.clone())));
        pairs.extend(
            self.blogpost_id
                .iter()
                .map(|value| ("blogpost-id", value.clone())),
        );
        pairs.extend(
            self.created_by
                .iter()
                .map(|value| ("created-by", value.clone())),
        );
        pairs.extend(
            self.assigned_to
                .iter()
                .map(|value| ("assigned-to", value.clone())),
        );
        pairs.extend(
            self.completed_by
                .iter()
                .map(|value| ("completed-by", value.clone())),
        );
        if let Some(value) = self.created_at_from {
            pairs.push(("created-at-from", value.to_string()));
        }
        if let Some(value) = self.created_at_to {
            pairs.push(("created-at-to", value.to_string()));
        }
        if let Some(value) = self.due_at_from {
            pairs.push(("due-at-from", value.to_string()));
        }
        if let Some(value) = self.due_at_to {
            pairs.push(("due-at-to", value.to_string()));
        }
        if let Some(value) = self.completed_at_from {
            pairs.push(("completed-at-from", value.to_string()));
        }
        if let Some(value) = self.completed_at_to {
            pairs.push(("completed-at-to", value.to_string()));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a CQL search.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContentSearchQuery {
    /// The space and content that functions such as `currentSpace()` mean, as JSON.
    pub cql_context: Option<String>,
    /// Whether to search archived spaces too.
    pub include_archived_spaces: Option<bool>,
    /// Whether to leave the other spaces out.
    pub exclude_current_spaces: Option<bool>,
    /// `highlight`, `indexed`, `none`, `highlight_unescaped` or `indexed_unescaped`.
    pub excerpt: Option<String>,
    /// What to add to each result, such as `content.body.view`.
    pub expand: Vec<String>,
    /// Where to go on, from
    /// [`ResultPage::next_cursor`](super::ResultPage::next_cursor).
    pub cursor: Option<String>,
    /// The page size.
    pub limit: Option<u32>,
}

impl ContentSearchQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`cql_context`](Self::cql_context).
    #[must_use]
    pub fn with_cql_context(mut self, cql_context: impl Into<String>) -> Self {
        self.cql_context = Some(cql_context.into());
        self
    }

    /// Sets [`include_archived_spaces`](Self::include_archived_spaces).
    #[must_use]
    pub const fn with_include_archived_spaces(mut self, include_archived_spaces: bool) -> Self {
        self.include_archived_spaces = Some(include_archived_spaces);
        self
    }

    /// Sets [`exclude_current_spaces`](Self::exclude_current_spaces).
    #[must_use]
    pub const fn with_exclude_current_spaces(mut self, exclude_current_spaces: bool) -> Self {
        self.exclude_current_spaces = Some(exclude_current_spaces);
        self
    }

    /// Sets [`excerpt`](Self::excerpt).
    #[must_use]
    pub fn with_excerpt(mut self, excerpt: impl Into<String>) -> Self {
        self.excerpt = Some(excerpt.into());
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
        self
    }

    /// Sets [`cursor`](Self::cursor).
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.cql_context {
            pairs.push(("cqlcontext", value.clone()));
        }
        if let Some(value) = self.include_archived_spaces {
            pairs.push(("includeArchivedSpaces", value.to_string()));
        }
        if let Some(value) = self.exclude_current_spaces {
            pairs.push(("excludeCurrentSpaces", value.to_string()));
        }
        if let Some(value) = &self.excerpt {
            pairs.push(("excerpt", value.clone()));
        }
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
        }
        if let Some(value) = &self.cursor {
            pairs.push(("cursor", value.clone()));
        }
        if let Some(value) = self.limit {
            pairs.push(("limit", value.to_string()));
        }
        pairs
    }
}

/// Options for a search for users.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UserSearchQuery {
    /// What to add to each result.
    pub expand: Vec<String>,
    /// Offset of the first result, from
    /// [`ResultPage::next_start`](super::ResultPage::next_start).
    pub start: Option<u64>,
    /// The page size.
    pub limit: Option<u32>,
}

impl UserSearchQuery {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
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

/// Options for a list of tasks that Confluence runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LongTaskQuery {
    /// Only tasks of this kind.
    pub key: Option<String>,
    /// Offset of the first task.
    pub start: Option<u64>,
    /// The page size.
    pub limit: Option<u32>,
}

impl LongTaskQuery {
    /// Options that send no parameter.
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

    /// Sets [`start`](Self::start).
    #[must_use]
    pub const fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets [`limit`](Self::limit).
    #[must_use]
    pub const fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.key {
            pairs.push(("key", value.clone()));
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

/// How to convert a body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConversionOptions {
    /// Key of the space that links in the body are resolved in.
    pub space_key_context: Option<String>,
    /// Id of the content that links in the body are resolved in.
    pub content_id_context: Option<String>,
    /// Whether an earlier result for the same input will do.
    pub allow_cache: Option<bool>,
    /// `current` or `version-at-save`.
    pub embedded_content_render: Option<String>,
    /// What to add to the result, such as `webresource`.
    pub expand: Vec<String>,
}

impl ConversionOptions {
    /// Options that send no parameter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`space_key_context`](Self::space_key_context).
    #[must_use]
    pub fn with_space_key_context(mut self, space_key_context: impl Into<String>) -> Self {
        self.space_key_context = Some(space_key_context.into());
        self
    }

    /// Sets [`content_id_context`](Self::content_id_context).
    #[must_use]
    pub fn with_content_id_context(mut self, content_id_context: impl Into<String>) -> Self {
        self.content_id_context = Some(content_id_context.into());
        self
    }

    /// Sets [`allow_cache`](Self::allow_cache).
    #[must_use]
    pub const fn with_allow_cache(mut self, allow_cache: bool) -> Self {
        self.allow_cache = Some(allow_cache);
        self
    }

    /// Sets [`embedded_content_render`](Self::embedded_content_render).
    #[must_use]
    pub fn with_embedded_content_render(
        mut self,
        embedded_content_render: impl Into<String>,
    ) -> Self {
        self.embedded_content_render = Some(embedded_content_render.into());
        self
    }

    /// Sets [`expand`](Self::expand).
    #[must_use]
    pub fn with_expand(mut self, expand: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.expand = expand.into_iter().map(Into::into).collect();
        self
    }

    /// The query parameters these options describe.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(value) = &self.space_key_context {
            pairs.push(("spaceKeyContext", value.clone()));
        }
        if let Some(value) = &self.content_id_context {
            pairs.push(("contentIdContext", value.clone()));
        }
        if let Some(value) = self.allow_cache {
            pairs.push(("allowCache", value.to_string()));
        }
        if let Some(value) = &self.embedded_content_render {
            pairs.push(("embeddedContentRender", value.clone()));
        }
        if !self.expand.is_empty() {
            pairs.push(("expand", self.expand.join(",")));
        }
        pairs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent<'a>(pairs: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
        pairs
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect()
    }

    #[test]
    fn upload_options_sends_each_option_under_its_own_name() {
        let options = UploadOptions::new()
            .with_minor_edit(true)
            .with_comment("comment")
            .with_status("status");
        assert_eq!(sent(&options.pairs()), [("status", "status")]);
    }

    #[test]
    fn page_query_sends_each_option_under_its_own_name() {
        let options = PageQuery::new()
            .with_id(["id1", "id2"])
            .with_space_id(["space_id1", "space_id2"])
            .with_status(["status1", "status2"])
            .with_title("title")
            .with_subtype("subtype")
            .with_body_format("body_format")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(9);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("id", "id1,id2"),
                ("space-id", "space_id1,space_id2"),
                ("status", "status1"),
                ("status", "status2"),
                ("title", "title"),
                ("subtype", "subtype"),
                ("body-format", "body_format"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "9")
            ]
        );
    }

    #[test]
    fn space_page_query_sends_each_option_under_its_own_name() {
        let options = SpacePageQuery::new()
            .with_depth("depth")
            .with_status(["status1", "status2"])
            .with_title("title")
            .with_body_format("body_format")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(7);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("depth", "depth"),
                ("status", "status1"),
                ("status", "status2"),
                ("title", "title"),
                ("body-format", "body_format"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "7")
            ]
        );
    }

    #[test]
    fn blog_post_query_sends_each_option_under_its_own_name() {
        let options = BlogPostQuery::new()
            .with_id(["id1", "id2"])
            .with_space_id(["space_id1", "space_id2"])
            .with_status(["status1", "status2"])
            .with_title("title")
            .with_body_format("body_format")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(8);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("id", "id1,id2"),
                ("space-id", "space_id1,space_id2"),
                ("status", "status1"),
                ("status", "status2"),
                ("title", "title"),
                ("body-format", "body_format"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "8")
            ]
        );
    }

    #[test]
    fn label_content_query_sends_each_option_under_its_own_name() {
        let options = LabelContentQuery::new()
            .with_space_id(["space_id1", "space_id2"])
            .with_body_format("body_format")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(5);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("space-id", "space_id1,space_id2"),
                ("body-format", "body_format"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "5")
            ]
        );
    }

    #[test]
    fn page_options_sends_each_option_under_its_own_name() {
        let options = PageOptions::new()
            .with_body_format("body_format")
            .with_get_draft(true)
            .with_status(["status1", "status2"])
            .with_version(4)
            .with_include_labels(true)
            .with_include_properties(true)
            .with_include_operations(true)
            .with_include_likes(true)
            .with_include_versions(true)
            .with_include_version(true)
            .with_include_favorited_by_current_user_status(true)
            .with_include_webresources(true)
            .with_include_collaborators(true);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("body-format", "body_format"),
                ("get-draft", "true"),
                ("status", "status1"),
                ("status", "status2"),
                ("version", "4"),
                ("include-labels", "true"),
                ("include-properties", "true"),
                ("include-operations", "true"),
                ("include-likes", "true"),
                ("include-versions", "true"),
                ("include-version", "true"),
                ("include-favorited-by-current-user-status", "true"),
                ("include-webresources", "true"),
                ("include-collaborators", "true")
            ]
        );
    }

    #[test]
    fn custom_content_query_sends_each_option_under_its_own_name() {
        let options = CustomContentQuery::new()
            .with_id(["id1", "id2"])
            .with_space_id(["space_id1", "space_id2"])
            .with_body_format("body_format")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(6);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("id", "id1,id2"),
                ("space-id", "space_id1,space_id2"),
                ("body-format", "body_format"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "6")
            ]
        );
    }

    #[test]
    fn custom_content_options_sends_each_option_under_its_own_name() {
        let options = CustomContentOptions::new()
            .with_body_format("body_format")
            .with_version(2)
            .with_include_labels(true)
            .with_include_properties(true)
            .with_include_operations(true)
            .with_include_versions(true)
            .with_include_version(true)
            .with_include_collaborators(true);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("body-format", "body_format"),
                ("version", "2"),
                ("include-labels", "true"),
                ("include-properties", "true"),
                ("include-operations", "true"),
                ("include-versions", "true"),
                ("include-version", "true"),
                ("include-collaborators", "true")
            ]
        );
    }

    #[test]
    fn tree_item_options_sends_each_option_under_its_own_name() {
        let options = TreeItemOptions::new()
            .with_include_collaborators(true)
            .with_include_direct_children(true)
            .with_include_operations(true)
            .with_include_properties(true);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("include-collaborators", "true"),
                ("include-direct-children", "true"),
                ("include-operations", "true"),
                ("include-properties", "true")
            ]
        );
    }

    #[test]
    fn list_query_sends_each_option_under_its_own_name() {
        let options = ListQuery::new()
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(3);
        assert_eq!(
            sent(&options.pairs()),
            [("sort", "sort"), ("cursor", "cursor"), ("limit", "3")]
        );
    }

    #[test]
    fn descendant_query_sends_each_option_under_its_own_name() {
        let options = DescendantQuery::new()
            .with_depth(1)
            .with_cursor("cursor")
            .with_limit(3);
        assert_eq!(
            sent(&options.pairs()),
            [("depth", "1"), ("cursor", "cursor"), ("limit", "3")]
        );
    }

    #[test]
    fn version_query_sends_each_option_under_its_own_name() {
        let options = VersionQuery::new()
            .with_body_format("body_format")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(4);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("body-format", "body_format"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "4")
            ]
        );
    }

    #[test]
    fn property_query_sends_each_option_under_its_own_name() {
        let options = PropertyQuery::new()
            .with_key("key")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(4);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("key", "key"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "4")
            ]
        );
    }

    #[test]
    fn attachment_query_sends_each_option_under_its_own_name() {
        let options = AttachmentQuery::new()
            .with_status(["status1", "status2"])
            .with_media_type("media_type")
            .with_filename("filename")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(6);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("status", "status1"),
                ("status", "status2"),
                ("mediaType", "media_type"),
                ("filename", "filename"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "6")
            ]
        );
    }

    #[test]
    fn attachment_options_sends_each_option_under_its_own_name() {
        let options = AttachmentOptions::new()
            .with_version(1)
            .with_include_labels(true)
            .with_include_properties(true)
            .with_include_operations(true)
            .with_include_versions(true)
            .with_include_version(true)
            .with_include_collaborators(true);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("version", "1"),
                ("include-labels", "true"),
                ("include-properties", "true"),
                ("include-operations", "true"),
                ("include-versions", "true"),
                ("include-version", "true"),
                ("include-collaborators", "true")
            ]
        );
    }

    #[test]
    fn thumbnail_options_sends_each_option_under_its_own_name() {
        let options = ThumbnailOptions::new()
            .with_version(1)
            .with_width(2)
            .with_height(3);
        assert_eq!(
            sent(&options.pairs()),
            [("version", "1"), ("width", "2"), ("height", "3")]
        );
    }

    #[test]
    fn comment_query_sends_each_option_under_its_own_name() {
        let options = CommentQuery::new()
            .with_body_format("body_format")
            .with_status(["status1", "status2"])
            .with_resolution_status(["resolution_status1", "resolution_status2"])
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(6);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("body-format", "body_format"),
                ("status", "status1"),
                ("status", "status2"),
                ("resolution-status", "resolution_status1"),
                ("resolution-status", "resolution_status2"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "6")
            ]
        );
    }

    #[test]
    fn comment_options_sends_each_option_under_its_own_name() {
        let options = CommentOptions::new()
            .with_body_format("body_format")
            .with_version(2)
            .with_include_properties(true)
            .with_include_operations(true)
            .with_include_likes(true)
            .with_include_versions(true)
            .with_include_version(true);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("body-format", "body_format"),
                ("version", "2"),
                ("include-properties", "true"),
                ("include-operations", "true"),
                ("include-likes", "true"),
                ("include-versions", "true"),
                ("include-version", "true")
            ]
        );
    }

    #[test]
    fn label_query_sends_each_option_under_its_own_name() {
        let options = LabelQuery::new()
            .with_prefix("prefix")
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(4);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("prefix", "prefix"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "4")
            ]
        );
    }

    #[test]
    fn all_labels_query_sends_each_option_under_its_own_name() {
        let options = AllLabelsQuery::new()
            .with_label_id(["label_id1", "label_id2"])
            .with_prefix(["prefix1", "prefix2"])
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(5);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("label-id", "label_id1,label_id2"),
                ("prefix", "prefix1,prefix2"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "5")
            ]
        );
    }

    #[test]
    fn space_query_sends_each_option_under_its_own_name() {
        let options = SpaceQuery::new()
            .with_ids(["ids1", "ids2"])
            .with_keys(["keys1", "keys2"])
            .with_space_type("space_type")
            .with_status("status")
            .with_labels(["labels1", "labels2"])
            .with_favorited_by("favorited_by")
            .with_not_favorited_by("not_favorited_by")
            .with_description_format("description_format")
            .with_include_icon(true)
            .with_sort("sort")
            .with_cursor("cursor")
            .with_limit(12);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("ids", "ids1,ids2"),
                ("keys", "keys1,keys2"),
                ("type", "space_type"),
                ("status", "status"),
                ("labels", "labels1,labels2"),
                ("favorited-by", "favorited_by"),
                ("not-favorited-by", "not_favorited_by"),
                ("description-format", "description_format"),
                ("include-icon", "true"),
                ("sort", "sort"),
                ("cursor", "cursor"),
                ("limit", "12")
            ]
        );
    }

    #[test]
    fn space_options_sends_each_option_under_its_own_name() {
        let options = SpaceOptions::new()
            .with_description_format("description_format")
            .with_include_icon(true)
            .with_include_operations(true)
            .with_include_properties(true)
            .with_include_permissions(true)
            .with_include_role_assignments(true)
            .with_include_labels(true);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("description-format", "description_format"),
                ("include-icon", "true"),
                ("include-operations", "true"),
                ("include-properties", "true"),
                ("include-permissions", "true"),
                ("include-role-assignments", "true"),
                ("include-labels", "true")
            ]
        );
    }

    #[test]
    fn space_role_query_sends_each_option_under_its_own_name() {
        let options = SpaceRoleQuery::new()
            .with_space_id("space_id")
            .with_role_type("role_type")
            .with_principal_id("principal_id")
            .with_principal_type("principal_type")
            .with_cursor("cursor")
            .with_limit(6);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("space-id", "space_id"),
                ("role-type", "role_type"),
                ("principal-id", "principal_id"),
                ("principal-type", "principal_type"),
                ("cursor", "cursor"),
                ("limit", "6")
            ]
        );
    }

    #[test]
    fn role_assignment_query_sends_each_option_under_its_own_name() {
        let options = RoleAssignmentQuery::new()
            .with_role_id("role_id")
            .with_role_type("role_type")
            .with_principal_id("principal_id")
            .with_principal_type("principal_type")
            .with_cursor("cursor")
            .with_limit(6);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("role-id", "role_id"),
                ("role-type", "role_type"),
                ("principal-id", "principal_id"),
                ("principal-type", "principal_type"),
                ("cursor", "cursor"),
                ("limit", "6")
            ]
        );
    }

    #[test]
    fn content_permission_query_sends_each_option_under_its_own_name() {
        let options = ContentPermissionQuery::new()
            .with_operation("operation")
            .with_principal_type("principal_type")
            .with_principal_id("principal_id")
            .with_cursor("cursor")
            .with_limit(5);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("operation", "operation"),
                ("principal-type", "principal_type"),
                ("principal-id", "principal_id"),
                ("cursor", "cursor"),
                ("limit", "5")
            ]
        );
    }

    #[test]
    fn task_query_sends_each_option_under_its_own_name() {
        let options = TaskQuery::new()
            .with_body_format("body_format")
            .with_include_blank_tasks(true)
            .with_status("status")
            .with_task_id(["task_id1", "task_id2"])
            .with_space_id(["space_id1", "space_id2"])
            .with_page_id(["page_id1", "page_id2"])
            .with_blogpost_id(["blogpost_id1", "blogpost_id2"])
            .with_created_by(["created_by1", "created_by2"])
            .with_assigned_to(["assigned_to1", "assigned_to2"])
            .with_completed_by(["completed_by1", "completed_by2"])
            .with_created_at_from(11)
            .with_created_at_to(12)
            .with_due_at_from(13)
            .with_due_at_to(14)
            .with_completed_at_from(15)
            .with_completed_at_to(16)
            .with_cursor("cursor")
            .with_limit(18);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("body-format", "body_format"),
                ("include-blank-tasks", "true"),
                ("status", "status"),
                ("task-id", "task_id1"),
                ("task-id", "task_id2"),
                ("space-id", "space_id1"),
                ("space-id", "space_id2"),
                ("page-id", "page_id1"),
                ("page-id", "page_id2"),
                ("blogpost-id", "blogpost_id1"),
                ("blogpost-id", "blogpost_id2"),
                ("created-by", "created_by1"),
                ("created-by", "created_by2"),
                ("assigned-to", "assigned_to1"),
                ("assigned-to", "assigned_to2"),
                ("completed-by", "completed_by1"),
                ("completed-by", "completed_by2"),
                ("created-at-from", "11"),
                ("created-at-to", "12"),
                ("due-at-from", "13"),
                ("due-at-to", "14"),
                ("completed-at-from", "15"),
                ("completed-at-to", "16"),
                ("cursor", "cursor"),
                ("limit", "18")
            ]
        );
    }

    #[test]
    fn content_search_query_sends_each_option_under_its_own_name() {
        let options = ContentSearchQuery::new()
            .with_cql_context("cql_context")
            .with_include_archived_spaces(true)
            .with_exclude_current_spaces(true)
            .with_excerpt("excerpt")
            .with_expand(["expand1", "expand2"])
            .with_cursor("cursor")
            .with_limit(7);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("cqlcontext", "cql_context"),
                ("includeArchivedSpaces", "true"),
                ("excludeCurrentSpaces", "true"),
                ("excerpt", "excerpt"),
                ("expand", "expand1,expand2"),
                ("cursor", "cursor"),
                ("limit", "7")
            ]
        );
    }

    #[test]
    fn user_search_query_sends_each_option_under_its_own_name() {
        let options = UserSearchQuery::new()
            .with_expand(["expand1", "expand2"])
            .with_start(2)
            .with_limit(3);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("expand", "expand1,expand2"),
                ("start", "2"),
                ("limit", "3")
            ]
        );
    }

    #[test]
    fn long_task_query_sends_each_option_under_its_own_name() {
        let options = LongTaskQuery::new()
            .with_key("key")
            .with_start(2)
            .with_limit(3);
        assert_eq!(
            sent(&options.pairs()),
            [("key", "key"), ("start", "2"), ("limit", "3")]
        );
    }

    #[test]
    fn conversion_options_sends_each_option_under_its_own_name() {
        let options = ConversionOptions::new()
            .with_space_key_context("space_key_context")
            .with_content_id_context("content_id_context")
            .with_allow_cache(true)
            .with_embedded_content_render("embedded_content_render")
            .with_expand(["expand1", "expand2"]);
        assert_eq!(
            sent(&options.pairs()),
            [
                ("spaceKeyContext", "space_key_context"),
                ("contentIdContext", "content_id_context"),
                ("allowCache", "true"),
                ("embeddedContentRender", "embedded_content_render"),
                ("expand", "expand1,expand2")
            ]
        );
    }
}
