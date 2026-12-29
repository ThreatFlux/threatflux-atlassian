//! Pages, blog posts, custom content, comments and the rest of the page tree.

use reqwest::Method;
use serde_json::{json, Value};

use super::model::{
    BlogPost, Comment, CursorPage, CustomContent, MovedPage, Page, TreeEntry, TreeItem,
};
use super::query::{
    BlogPostQuery, CommentOptions, CommentQuery, CustomContentOptions, CustomContentQuery,
    DescendantQuery, LabelContentQuery, ListQuery, PageOptions, PageQuery, SpacePageQuery,
    TreeItemOptions,
};
use super::request::{
    BodyInput, CreateBlogPost, CreateCustomContent, CreateDatabase, CreateFolder, CreatePage,
    CreateSmartLink, CreateWhiteboard, MovePosition, TextSelection, UpdateBlogPost,
    UpdateCustomContent, UpdateInlineComment, UpdatePage, VersionInput,
};
use super::{flag, member, with_id, with_type, Confluence, ContentKind, ContentRef};
use crate::client::{Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};

/// What can be in the page tree without being a page.
const TREE_ITEMS: &[ContentKind] = &[
    ContentKind::Folder,
    ContentKind::Whiteboard,
    ContentKind::Database,
    ContentKind::SmartLink,
];

/// What has a place in the page tree.
const IN_TREE: &[ContentKind] = &[
    ContentKind::Page,
    ContentKind::Folder,
    ContentKind::Whiteboard,
    ContentKind::Database,
    ContentKind::SmartLink,
];

/// The two kinds of comment.
const COMMENTS: &[ContentKind] = &[ContentKind::FooterComment, ContentKind::InlineComment];

/// What a footer comment can be on.
const FOOTER_COMMENTED: &[ContentKind] = &[
    ContentKind::Page,
    ContentKind::BlogPost,
    ContentKind::Attachment,
    ContentKind::CustomContent,
];

/// The kinds of content that are written on, rather than drawn or attached.
const POSTS: &[ContentKind] = &[ContentKind::Page, ContentKind::BlogPost];

/// The body of a new inline comment, or of an answer to one.
fn inline_comment_body(
    on: ContentRef<'_>,
    body: &BodyInput,
    selection: Option<&TextSelection>,
) -> Result<Value> {
    let answers = on.kind() == ContentKind::InlineComment;
    if answers == selection.is_some() {
        return Err(AtlassianError::validation(
            "a new inline comment needs the text it is on, and an answer to one takes none",
        ));
    }
    let mut request = json!({ "body": body });
    request[on.member()?] = json!(on.id());
    if let Some(selection) = selection {
        request["inlineCommentProperties"] = serde_json::to_value(selection)?;
    }
    Ok(request)
}

impl Confluence<'_> {
    /// Lists pages across spaces. `GET /wiki/api/v2/pages`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_pages(&self, options: &PageQuery) -> Result<CursorPage<Page>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "pages"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the pages of a space. `GET /wiki/api/v2/spaces/{space_id}/pages`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_pages(
        &self,
        space_id: &str,
        options: &SpacePageQuery,
    ) -> Result<CursorPage<Page>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces", space_id, "pages"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the pages with a label. `GET /wiki/api/v2/labels/{label_id}/pages`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_label_pages(
        &self,
        label_id: &str,
        options: &LabelContentQuery,
    ) -> Result<CursorPage<Page>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "labels", label_id, "pages"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a page. `GET /wiki/api/v2/pages/{page_id}`.
    ///
    /// The body is included only if [`body_format`](PageOptions::body_format) names a
    /// representation.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_page(&self, page_id: &str, options: &PageOptions) -> Result<Page> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "pages", page_id];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Creates a page. `POST /wiki/api/v2/pages`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_page(&self, page: &CreatePage) -> Result<Page> {
        let query = page.pairs();
        let body = serde_json::to_value(page)?;
        let segments = ["wiki", "api", "v2", "pages"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Replaces the title and body of a page. `PUT /wiki/api/v2/pages/{page_id}`.
    ///
    /// Confluence answers 409 if the version number is not the next one, which means
    /// that someone else changed the page. It can answer the same in a space where
    /// publishing needs approval, so read the page again before trying once more.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_page(&self, page_id: &str, page: &UpdatePage) -> Result<Page> {
        let body = with_id(page, page_id)?;
        let segments = ["wiki", "api", "v2", "pages", page_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Changes the title of a page and nothing else. `PUT
    /// /wiki/api/v2/pages/{page_id}/title`.
    ///
    /// `status` is `current` for the published page and `draft` for the draft.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn rename_page(&self, page_id: &str, title: &str, status: &str) -> Result<Page> {
        let body = json!({ "title": title, "status": status });
        let segments = ["wiki", "api", "v2", "pages", page_id, "title"];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Moves a page to the trash. `DELETE /wiki/api/v2/pages/{page_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_page(&self, page_id: &str) -> Result<()> {
        let segments = ["wiki", "api", "v2", "pages", page_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Deletes the draft of a page for good. `DELETE /wiki/api/v2/pages/{page_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_page_draft(&self, page_id: &str) -> Result<()> {
        let query = flag("draft");
        let segments = ["wiki", "api", "v2", "pages", page_id];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Deletes a page that is in the trash for good. `DELETE
    /// /wiki/api/v2/pages/{page_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn purge_page(&self, page_id: &str) -> Result<()> {
        let query = flag("purge");
        let segments = ["wiki", "api", "v2", "pages", page_id];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Moves a page, with what is below it, beside or under another one. `PUT
    /// /wiki/rest/api/content/{page_id}/move/{position}/{target_id}`.
    ///
    /// Moving a page beside one that is at the top level of a space puts it there too,
    /// where the page tree does not show it.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn move_page(
        &self,
        page_id: &str,
        position: MovePosition,
        target_id: &str,
    ) -> Result<MovedPage> {
        let segments = [
            "wiki",
            "rest",
            "api",
            "content",
            page_id,
            "move",
            position.as_str(),
            target_id,
        ];
        self.transport
            .store(TransportRequest::new(
                Method::PUT,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists blog posts across spaces. `GET /wiki/api/v2/blogposts`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_blog_posts(&self, options: &BlogPostQuery) -> Result<CursorPage<BlogPost>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "blogposts"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the blog posts of a space. `GET /wiki/api/v2/spaces/{space_id}/blogposts`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_blog_posts(
        &self,
        space_id: &str,
        options: &BlogPostQuery,
    ) -> Result<CursorPage<BlogPost>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces", space_id, "blogposts"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the blog posts with a label. `GET
    /// /wiki/api/v2/labels/{label_id}/blogposts`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_label_blog_posts(
        &self,
        label_id: &str,
        options: &LabelContentQuery,
    ) -> Result<CursorPage<BlogPost>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "labels", label_id, "blogposts"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a blog post. `GET /wiki/api/v2/blogposts/{blog_post_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_blog_post(
        &self,
        blog_post_id: &str,
        options: &PageOptions,
    ) -> Result<BlogPost> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "blogposts", blog_post_id];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Creates a blog post. `POST /wiki/api/v2/blogposts`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_blog_post(&self, post: &CreateBlogPost) -> Result<BlogPost> {
        let query = post.pairs();
        let body = serde_json::to_value(post)?;
        let segments = ["wiki", "api", "v2", "blogposts"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Replaces the title and body of a blog post. `PUT
    /// /wiki/api/v2/blogposts/{blog_post_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_blog_post(
        &self,
        blog_post_id: &str,
        post: &UpdateBlogPost,
    ) -> Result<BlogPost> {
        let body = with_id(post, blog_post_id)?;
        let segments = ["wiki", "api", "v2", "blogposts", blog_post_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Moves a blog post to the trash. `DELETE /wiki/api/v2/blogposts/{blog_post_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_blog_post(&self, blog_post_id: &str) -> Result<()> {
        let segments = ["wiki", "api", "v2", "blogposts", blog_post_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Deletes the draft of a blog post for good. `DELETE
    /// /wiki/api/v2/blogposts/{blog_post_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_blog_post_draft(&self, blog_post_id: &str) -> Result<()> {
        let query = flag("draft");
        let segments = ["wiki", "api", "v2", "blogposts", blog_post_id];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Deletes a blog post that is in the trash for good. `DELETE
    /// /wiki/api/v2/blogposts/{blog_post_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn purge_blog_post(&self, blog_post_id: &str) -> Result<()> {
        let query = flag("purge");
        let segments = ["wiki", "api", "v2", "blogposts", blog_post_id];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists custom content of one type across spaces. `GET
    /// /wiki/api/v2/custom-content`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_custom_content(
        &self,
        content_type: &str,
        options: &CustomContentQuery,
    ) -> Result<CursorPage<CustomContent>> {
        let query = with_type(options.pairs(), content_type);
        let segments = ["wiki", "api", "v2", "custom-content"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the custom content of one type on a page or blog post. `GET
    /// /wiki/api/v2/{kind}/{id}/custom-content`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no custom content,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_custom_content_in(
        &self,
        content: ContentRef<'_>,
        content_type: &str,
        options: &CustomContentQuery,
    ) -> Result<CursorPage<CustomContent>> {
        content.require(POSTS, "custom content")?;
        let query = with_type(options.pairs(), content_type);
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "custom-content",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the custom content of one type in a space. `GET
    /// /wiki/api/v2/spaces/{space_id}/custom-content`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_custom_content(
        &self,
        space_id: &str,
        content_type: &str,
        options: &CustomContentQuery,
    ) -> Result<CursorPage<CustomContent>> {
        let query = with_type(options.pairs(), content_type);
        let segments = ["wiki", "api", "v2", "spaces", space_id, "custom-content"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists what custom content is below other custom content. `GET
    /// /wiki/api/v2/custom-content/{content_id}/children`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_custom_content_children(
        &self,
        content_id: &str,
        options: &ListQuery,
    ) -> Result<CursorPage<TreeEntry>> {
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            "custom-content",
            content_id,
            "children",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads custom content. `GET /wiki/api/v2/custom-content/{content_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_custom_content(
        &self,
        content_id: &str,
        options: &CustomContentOptions,
    ) -> Result<CustomContent> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "custom-content", content_id];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Creates custom content. `POST /wiki/api/v2/custom-content`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_custom_content(
        &self,
        content: &CreateCustomContent,
    ) -> Result<CustomContent> {
        let body = serde_json::to_value(content)?;
        let segments = ["wiki", "api", "v2", "custom-content"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Replaces the title and body of custom content. `PUT
    /// /wiki/api/v2/custom-content/{content_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_custom_content(
        &self,
        content_id: &str,
        content: &UpdateCustomContent,
    ) -> Result<CustomContent> {
        let body = with_id(content, content_id)?;
        let segments = ["wiki", "api", "v2", "custom-content", content_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes custom content. Its type decides whether it goes to the trash. `DELETE
    /// /wiki/api/v2/custom-content/{content_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_custom_content(&self, content_id: &str) -> Result<()> {
        let segments = ["wiki", "api", "v2", "custom-content", content_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Deletes custom content that is in the trash for good. `DELETE
    /// /wiki/api/v2/custom-content/{content_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn purge_custom_content(&self, content_id: &str) -> Result<()> {
        let query = flag("purge");
        let segments = ["wiki", "api", "v2", "custom-content", content_id];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Creates a folder. `POST /wiki/api/v2/folders`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_folder(&self, folder: &CreateFolder) -> Result<TreeItem> {
        let body = serde_json::to_value(folder)?;
        let segments = ["wiki", "api", "v2", "folders"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Creates a whiteboard. `POST /wiki/api/v2/whiteboards`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_whiteboard(&self, whiteboard: &CreateWhiteboard) -> Result<TreeItem> {
        let query = whiteboard.pairs();
        let body = serde_json::to_value(whiteboard)?;
        let segments = ["wiki", "api", "v2", "whiteboards"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Creates a database, without fields or entries. `POST /wiki/api/v2/databases`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_database(&self, database: &CreateDatabase) -> Result<TreeItem> {
        let query = database.pairs();
        let body = serde_json::to_value(database)?;
        let segments = ["wiki", "api", "v2", "databases"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Puts a Smart Link in the page tree. `POST /wiki/api/v2/embeds`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_smart_link(&self, link: &CreateSmartLink) -> Result<TreeItem> {
        let body = serde_json::to_value(link)?;
        let segments = ["wiki", "api", "v2", "embeds"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads a folder, whiteboard, database or Smart Link. `GET /wiki/api/v2/{item}`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no place among the
    /// folders and boards, before anything is sent. Otherwise whatever the transport
    /// returns.
    pub async fn get_tree_item(
        &self,
        item: ContentRef<'_>,
        options: &TreeItemOptions,
    ) -> Result<TreeItem> {
        item.require(TREE_ITEMS, "place among the folders and boards")?;
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", item.kind().segment(), item.id()];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Moves a folder, whiteboard, database or Smart Link to the trash. `DELETE
    /// /wiki/api/v2/{item}`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no place among the
    /// folders and boards, before anything is sent. Otherwise whatever the transport
    /// returns.
    pub async fn delete_tree_item(&self, item: ContentRef<'_>) -> Result<()> {
        item.require(TREE_ITEMS, "place among the folders and boards")?;
        let segments = ["wiki", "api", "v2", item.kind().segment(), item.id()];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists what is directly below an item in the page tree. `GET
    /// /wiki/api/v2/{item}/direct-children`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no place in the
    /// page tree, before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_children(
        &self,
        item: ContentRef<'_>,
        options: &ListQuery,
    ) -> Result<CursorPage<TreeEntry>> {
        item.require(IN_TREE, "place in the page tree")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            item.kind().segment(),
            item.id(),
            "direct-children",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists what is below an item in the page tree, several levels deep. `GET
    /// /wiki/api/v2/{item}/descendants`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no place in the
    /// page tree, before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_descendants(
        &self,
        item: ContentRef<'_>,
        options: &DescendantQuery,
    ) -> Result<CursorPage<TreeEntry>> {
        item.require(IN_TREE, "place in the page tree")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            item.kind().segment(),
            item.id(),
            "descendants",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists what an item is under, from the top down. `GET
    /// /wiki/api/v2/{item}/ancestors`.
    ///
    /// The list has no cursor. If there are more ancestors than `limit`, list those of
    /// the first one it returned.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no place in the
    /// page tree, before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_ancestors(
        &self,
        item: ContentRef<'_>,
        limit: Option<u32>,
    ) -> Result<CursorPage<TreeEntry>> {
        item.require(IN_TREE, "place in the page tree")?;
        let query = limit
            .map(|limit| ("limit", limit.to_string()))
            .into_iter()
            .collect::<Vec<_>>();
        let segments = [
            "wiki",
            "api",
            "v2",
            item.kind().segment(),
            item.id(),
            "ancestors",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the footer comments across the site. `GET /wiki/api/v2/footer-comments`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_all_footer_comments(
        &self,
        options: &CommentQuery,
    ) -> Result<CursorPage<Comment>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "footer-comments"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the inline comments across the site. `GET /wiki/api/v2/inline-comments`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_all_inline_comments(
        &self,
        options: &CommentQuery,
    ) -> Result<CursorPage<Comment>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "inline-comments"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the comments below an item. Answers to them are lists of their own. `GET
    /// /wiki/api/v2/{kind}/{id}/footer-comments`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no footer
    /// comments, before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_footer_comments(
        &self,
        content: ContentRef<'_>,
        options: &CommentQuery,
    ) -> Result<CursorPage<Comment>> {
        content.require(FOOTER_COMMENTED, "footer comments")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "footer-comments",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the comments beside the text of a page or blog post. `GET
    /// /wiki/api/v2/{kind}/{id}/inline-comments`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no inline
    /// comments, before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_inline_comments(
        &self,
        content: ContentRef<'_>,
        options: &CommentQuery,
    ) -> Result<CursorPage<Comment>> {
        content.require(POSTS, "inline comments")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "inline-comments",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the answers to a comment. `GET /wiki/api/v2/{comment}/children`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no answers, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn list_comment_replies(
        &self,
        comment: ContentRef<'_>,
        options: &CommentQuery,
    ) -> Result<CursorPage<Comment>> {
        comment.require(COMMENTS, "answers")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            comment.kind().segment(),
            comment.id(),
            "children",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a comment. `GET /wiki/api/v2/{comment}`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no comment behind
    /// it, before anything is sent. Otherwise whatever the transport returns.
    pub async fn get_comment(
        &self,
        comment: ContentRef<'_>,
        options: &CommentOptions,
    ) -> Result<Comment> {
        comment.require(COMMENTS, "comment behind it")?;
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", comment.kind().segment(), comment.id()];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Comments below an item, or answers a footer comment. `POST
    /// /wiki/api/v2/footer-comments`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for something that takes no footer comments,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn create_footer_comment(
        &self,
        on: ContentRef<'_>,
        body: &BodyInput,
    ) -> Result<Comment> {
        if !FOOTER_COMMENTED.contains(&on.kind()) && on.kind() != ContentKind::FooterComment {
            return Err(on.refusal("footer comments"));
        }
        let body = member(on.member()?, on.id(), body);
        let segments = ["wiki", "api", "v2", "footer-comments"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Comments on text of a page or blog post, or answers an inline comment. `POST
    /// /wiki/api/v2/inline-comments`.
    ///
    /// A new comment needs the text it is on. An answer takes no selection, because it
    /// belongs to the comment it answers.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for something that takes no inline comments, or
    /// if the selection is missing or not wanted, before anything is sent. Otherwise
    /// whatever the transport returns.
    pub async fn create_inline_comment(
        &self,
        on: ContentRef<'_>,
        body: &BodyInput,
        selection: Option<&TextSelection>,
    ) -> Result<Comment> {
        if !POSTS.contains(&on.kind()) && on.kind() != ContentKind::InlineComment {
            return Err(on.refusal("inline comments"));
        }
        let body = inline_comment_body(on, body, selection)?;
        let segments = ["wiki", "api", "v2", "inline-comments"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Replaces the text of a footer comment. `PUT
    /// /wiki/api/v2/footer-comments/{comment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_footer_comment(
        &self,
        comment_id: &str,
        body: &BodyInput,
        version: &VersionInput,
    ) -> Result<Comment> {
        let body = json!({ "version": version, "body": body });
        let segments = ["wiki", "api", "v2", "footer-comments", comment_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Changes the text of an inline comment, or resolves or reopens it. `PUT
    /// /wiki/api/v2/inline-comments/{comment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_inline_comment(
        &self,
        comment_id: &str,
        change: &UpdateInlineComment,
    ) -> Result<Comment> {
        let body = serde_json::to_value(change)?;
        let segments = ["wiki", "api", "v2", "inline-comments", comment_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a comment for good. `DELETE /wiki/api/v2/{comment}`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no comment behind
    /// it, before anything is sent. Otherwise whatever the transport returns.
    pub async fn delete_comment(&self, comment: ContentRef<'_>) -> Result<()> {
        comment.require(COMMENTS, "comment behind it")?;
        let segments = ["wiki", "api", "v2", comment.kind().segment(), comment.id()];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }
}
