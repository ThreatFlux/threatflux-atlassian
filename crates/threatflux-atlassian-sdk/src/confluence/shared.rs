//! What most kinds of content have: attachments, labels, versions, properties,
//! likes, permissions and classification.

use reqwest::{multipart, Method};
use serde_json::{json, Value};

use super::model::{
    Attachment, ClassificationLevel, ContentPermission, ContentProperty, CursorPage, Label,
    LegacyContent, Like, LikeCount, PermittedOperations, RestoredVersion, RestrictionState,
    ResultPage, Version,
};
use super::query::{
    AllLabelsQuery, AttachmentOptions, AttachmentQuery, ContentPermissionQuery, LabelQuery,
    ListQuery, PropertyQuery, ThumbnailOptions, UploadOptions, VersionQuery,
};
use super::request::{ContentPermissionInput, LabelInput, PermissionRemoval, VersionInput};
use super::{flag, Confluence, ContentKind, ContentRef};
use crate::client::{Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};
use crate::upload::UploadFile;

/// What holds attachments.
const WITH_ATTACHMENTS: &[ContentKind] = &[
    ContentKind::Page,
    ContentKind::BlogPost,
    ContentKind::CustomContent,
];

/// What holds labels.
const WITH_LABELS: &[ContentKind] = &[
    ContentKind::Page,
    ContentKind::BlogPost,
    ContentKind::CustomContent,
    ContentKind::Attachment,
];

/// What keeps its versions.
const WITH_VERSIONS: &[ContentKind] = &[
    ContentKind::Page,
    ContentKind::BlogPost,
    ContentKind::CustomContent,
    ContentKind::Attachment,
    ContentKind::FooterComment,
    ContentKind::InlineComment,
];

/// What can be liked.
const WITH_LIKES: &[ContentKind] = &[
    ContentKind::Page,
    ContentKind::BlogPost,
    ContentKind::FooterComment,
    ContentKind::InlineComment,
];

/// What has permissions of its own.
const WITH_PERMISSIONS: &[ContentKind] = &[
    ContentKind::Page,
    ContentKind::BlogPost,
    ContentKind::Folder,
    ContentKind::Whiteboard,
    ContentKind::Database,
];

/// What can be classified.
const WITH_CLASSIFICATION: &[ContentKind] = &[
    ContentKind::Page,
    ContentKind::BlogPost,
    ContentKind::Whiteboard,
    ContentKind::Database,
];

/// The multipart form for one file.
///
/// `minorEdit` goes along even when it was not chosen, because Confluence marks it as
/// required.
fn upload_form(file: UploadFile, options: &UploadOptions) -> Result<multipart::Form> {
    let minor_edit = options.minor_edit.unwrap_or_default().to_string();
    let form = multipart::Form::new()
        .part("file", file.into_part())
        .text("minorEdit", minor_edit);
    let Some(comment) = &options.comment else {
        return Ok(form);
    };
    let comment = multipart::Part::text(comment.clone()).mime_str("text/plain; charset=utf-8")?;
    Ok(form.part("comment", comment))
}

/// The query that lets a caller take away their own access.
fn lockout(allowed: bool) -> Vec<(&'static str, String)> {
    if allowed {
        flag("allow-self-lockout").to_vec()
    } else {
        Vec::new()
    }
}

impl Confluence<'_> {
    /// Lists attachments across the site. `GET /wiki/api/v2/attachments`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_all_attachments(
        &self,
        options: &AttachmentQuery,
    ) -> Result<CursorPage<Attachment>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "attachments"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the attachments of a page, blog post or custom content. `GET
    /// /wiki/api/v2/{kind}/{id}/attachments`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no attachments,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_attachments(
        &self,
        content: ContentRef<'_>,
        options: &AttachmentQuery,
    ) -> Result<CursorPage<Attachment>> {
        content.require(WITH_ATTACHMENTS, "attachments")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "attachments",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the attachments with a label. `GET
    /// /wiki/api/v2/labels/{label_id}/attachments`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_label_attachments(
        &self,
        label_id: &str,
        options: &ListQuery,
    ) -> Result<CursorPage<Attachment>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "labels", label_id, "attachments"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads what is known about an attachment. `GET
    /// /wiki/api/v2/attachments/{attachment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_attachment(
        &self,
        attachment_id: &str,
        options: &AttachmentOptions,
    ) -> Result<Attachment> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "attachments", attachment_id];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Moves an attachment to the trash. `DELETE
    /// /wiki/api/v2/attachments/{attachment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_attachment(&self, attachment_id: &str) -> Result<()> {
        let segments = ["wiki", "api", "v2", "attachments", attachment_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Deletes an attachment that is in the trash for good. `DELETE
    /// /wiki/api/v2/attachments/{attachment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn purge_attachment(&self, attachment_id: &str) -> Result<()> {
        let query = flag("purge");
        let segments = ["wiki", "api", "v2", "attachments", attachment_id];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Downloads the file of an attachment. `GET
    /// /wiki/rest/api/content/{content_id}/child/attachment/{attachment_id}/download`.
    ///
    /// `content_id` is the page, blog post or other content that holds the attachment.
    /// The download link in an [`Attachment`] refuses API tokens, and this route takes
    /// them. The file is held in memory as a whole.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn download_attachment(
        &self,
        content_id: &str,
        attachment_id: &str,
        version: Option<u64>,
    ) -> Result<Vec<u8>> {
        let query = version
            .map(|version| ("version", version.to_string()))
            .into_iter()
            .collect::<Vec<_>>();
        let segments = [
            "wiki",
            "rest",
            "api",
            "content",
            content_id,
            "child",
            "attachment",
            attachment_id,
            "download",
        ];
        self.transport
            .download(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Downloads a small picture of an attachment. `GET
    /// /wiki/api/v2/attachments/{attachment_id}/thumbnail/download`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn download_thumbnail(
        &self,
        attachment_id: &str,
        options: &ThumbnailOptions,
    ) -> Result<Vec<u8>> {
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            "attachments",
            attachment_id,
            "thumbnail",
            "download",
        ];
        self.transport
            .download(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Attaches a new file. `POST /wiki/rest/api/content/{content_id}/child/attachment`.
    ///
    /// Confluence refuses a name that the content already has. Use
    /// [`create_or_update_attachment`](Self::create_or_update_attachment) to replace a
    /// file.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_attachment(
        &self,
        content_id: &str,
        file: UploadFile,
        options: &UploadOptions,
    ) -> Result<ResultPage<LegacyContent>> {
        self.upload(Method::POST, content_id, file, options).await
    }

    /// Attaches a file, as a new version if the content has one with that name. `PUT
    /// /wiki/rest/api/content/{content_id}/child/attachment`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_or_update_attachment(
        &self,
        content_id: &str,
        file: UploadFile,
        options: &UploadOptions,
    ) -> Result<ResultPage<LegacyContent>> {
        self.upload(Method::PUT, content_id, file, options).await
    }

    /// Sends one file to the attachments of some content.
    async fn upload(
        &self,
        method: Method,
        content_id: &str,
        file: UploadFile,
        options: &UploadOptions,
    ) -> Result<ResultPage<LegacyContent>> {
        let query = options.pairs();
        let form = upload_form(file, options)?;
        let segments = [
            "wiki",
            "rest",
            "api",
            "content",
            content_id,
            "child",
            "attachment",
        ];
        // Sending a file twice makes a second version even with PUT.
        self.transport
            .store(
                TransportRequest::new(method, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .multipart(form),
            )
            .await
    }

    /// Replaces the file of an attachment, as a new version. `POST
    /// /wiki/rest/api/content/{content_id}/child/attachment/{attachment_id}/data`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_attachment_file(
        &self,
        content_id: &str,
        attachment_id: &str,
        file: UploadFile,
        options: &UploadOptions,
    ) -> Result<LegacyContent> {
        let form = upload_form(file, options)?;
        let segments = [
            "wiki",
            "rest",
            "api",
            "content",
            content_id,
            "child",
            "attachment",
            attachment_id,
            "data",
        ];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .multipart(form),
            )
            .await
    }

    /// Lists the labels in use on the site. `GET /wiki/api/v2/labels`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_all_labels(&self, options: &AllLabelsQuery) -> Result<CursorPage<Label>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "labels"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the labels of a page, blog post, custom content or attachment. `GET
    /// /wiki/api/v2/{kind}/{id}/labels`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no labels, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn list_labels(
        &self,
        content: ContentRef<'_>,
        options: &LabelQuery,
    ) -> Result<CursorPage<Label>> {
        content.require(WITH_LABELS, "labels")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "labels",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Adds labels to a page, blog post, attachment or other content. `POST
    /// /wiki/rest/api/content/{content_id}/label`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if there is no label, before anything is sent.
    /// Otherwise whatever the transport returns.
    pub async fn add_labels(
        &self,
        content_id: &str,
        labels: &[LabelInput],
    ) -> Result<ResultPage<Label>> {
        if labels.is_empty() {
            return Err(AtlassianError::validation("name at least one label to add"));
        }
        let body = serde_json::to_value(labels)?;
        let segments = ["wiki", "rest", "api", "content", content_id, "label"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Takes a label off a page, blog post, attachment or other content. `DELETE
    /// /wiki/rest/api/content/{content_id}/label`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn remove_label(&self, content_id: &str, name: &str) -> Result<()> {
        let query = [("name", name)];
        let segments = ["wiki", "rest", "api", "content", content_id, "label"];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the versions of an item, newest first unless sorted otherwise. `GET
    /// /wiki/api/v2/{kind}/{id}/versions`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no versions,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_versions(
        &self,
        content: ContentRef<'_>,
        options: &VersionQuery,
    ) -> Result<CursorPage<Version>> {
        content.require(WITH_VERSIONS, "versions")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "versions",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads about one version of an item. `GET
    /// /wiki/api/v2/{kind}/{id}/versions/{number}`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no versions,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn get_version(&self, content: ContentRef<'_>, number: u64) -> Result<Version> {
        content.require(WITH_VERSIONS, "versions")?;
        let number = number.to_string();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "versions",
            number.as_str(),
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Makes an old version of an item its current one, as a new version. `POST
    /// /wiki/rest/api/content/{content_id}/version`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn restore_version(
        &self,
        content_id: &str,
        number: u64,
        message: &str,
        restore_title: bool,
    ) -> Result<RestoredVersion> {
        let body = json!({ "operationKey": "restore", "params": { "versionNumber": number, "message": message, "restoreTitle": restore_title } });
        let segments = ["wiki", "rest", "api", "content", content_id, "version"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Deletes an old version of an item for good. The current one cannot be deleted.
    /// `DELETE /wiki/rest/api/content/{content_id}/version/{number}`.
    ///
    /// The next version then shows its changes as well.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_version(&self, content_id: &str, number: u64) -> Result<()> {
        let number = number.to_string();
        let segments = [
            "wiki",
            "rest",
            "api",
            "content",
            content_id,
            "version",
            number.as_str(),
        ];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the properties of an item. `GET /wiki/api/v2/{kind}/{id}/properties`.
    ///
    /// The properties of comments are under `comments` for both kinds of comment.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_properties(
        &self,
        content: ContentRef<'_>,
        options: &PropertyQuery,
    ) -> Result<CursorPage<ContentProperty>> {
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.property_segment(),
            content.id(),
            "properties",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a property of an item. `GET
    /// /wiki/api/v2/{kind}/{id}/properties/{property_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_property(
        &self,
        content: ContentRef<'_>,
        property_id: &str,
    ) -> Result<ContentProperty> {
        let segments = [
            "wiki",
            "api",
            "v2",
            content.property_segment(),
            content.id(),
            "properties",
            property_id,
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Stores a value on an item under a new key. `POST
    /// /wiki/api/v2/{kind}/{id}/properties`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_property(
        &self,
        content: ContentRef<'_>,
        key: &str,
        value: &Value,
    ) -> Result<ContentProperty> {
        let body = json!({ "key": key, "value": value });
        let segments = [
            "wiki",
            "api",
            "v2",
            content.property_segment(),
            content.id(),
            "properties",
        ];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Replaces the value of a property. `PUT
    /// /wiki/api/v2/{kind}/{id}/properties/{property_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_property(
        &self,
        content: ContentRef<'_>,
        property_id: &str,
        key: &str,
        value: &Value,
        version: &VersionInput,
    ) -> Result<ContentProperty> {
        let body = json!({ "key": key, "value": value, "version": version });
        let segments = [
            "wiki",
            "api",
            "v2",
            content.property_segment(),
            content.id(),
            "properties",
            property_id,
        ];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a property of an item. `DELETE
    /// /wiki/api/v2/{kind}/{id}/properties/{property_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_property(&self, content: ContentRef<'_>, property_id: &str) -> Result<()> {
        let segments = [
            "wiki",
            "api",
            "v2",
            content.property_segment(),
            content.id(),
            "properties",
            property_id,
        ];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Counts the likes of an item. `GET /wiki/api/v2/{kind}/{id}/likes/count`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no likes, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn count_likes(&self, content: ContentRef<'_>) -> Result<LikeCount> {
        content.require(WITH_LIKES, "likes")?;
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "likes",
            "count",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists who liked an item. `GET /wiki/api/v2/{kind}/{id}/likes/users`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no likes, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn list_likes(
        &self,
        content: ContentRef<'_>,
        options: &ListQuery,
    ) -> Result<CursorPage<Like>> {
        content.require(WITH_LIKES, "likes")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "likes",
            "users",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists what the caller may do with an item. `GET
    /// /wiki/api/v2/{kind}/{id}/operations`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_operations(&self, content: ContentRef<'_>) -> Result<PermittedOperations> {
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "operations",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads whether an item has restrictions of its own. `GET
    /// /wiki/api/v2/{kind}/{id}/restriction-state`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no permissions of
    /// its own, before anything is sent. Otherwise whatever the transport returns.
    pub async fn get_restriction_state(&self, content: ContentRef<'_>) -> Result<RestrictionState> {
        content.require(WITH_PERMISSIONS, "permissions of its own")?;
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "restriction-state",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Opens or restricts an item. The states are `OPEN`, `EDIT_RESTRICTED` and
    /// `VIEW_RESTRICTED`. `PUT /wiki/api/v2/{kind}/{id}/restriction-state`.
    ///
    /// Confluence refuses a change that would take the caller's own access away, unless
    /// `allow_self_lockout` is set.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no permissions of
    /// its own, before anything is sent. Otherwise whatever the transport returns.
    pub async fn set_restriction_state(
        &self,
        content: ContentRef<'_>,
        state: &str,
        allow_self_lockout: bool,
    ) -> Result<RestrictionState> {
        content.require(WITH_PERMISSIONS, "permissions of its own")?;
        let query = lockout(allow_self_lockout);
        let body = json!({ "state": state });
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "restriction-state",
        ];
        self.transport
            .store(
                TransportRequest::new(Method::PUT, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Lists the permissions given on an item itself. `GET
    /// /wiki/api/v2/{kind}/{id}/permissions`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no permissions of
    /// its own, before anything is sent. Otherwise whatever the transport returns.
    pub async fn list_permissions(
        &self,
        content: ContentRef<'_>,
        options: &ContentPermissionQuery,
    ) -> Result<CursorPage<ContentPermission>> {
        content.require(WITH_PERMISSIONS, "permissions of its own")?;
        let query = options.pairs();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "permissions",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Gives users and groups permissions on an item, beside those it has. `POST
    /// /wiki/api/v2/{kind}/{id}/permissions`.
    ///
    /// Someone has either `read` or `update`, so giving `read` to a user who has
    /// `update` takes editing away. The reply holds the first 250 permissions.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no permissions of
    /// its own, before anything is sent. Otherwise whatever the transport returns.
    pub async fn add_permissions(
        &self,
        content: ContentRef<'_>,
        permissions: &[ContentPermissionInput],
        allow_self_lockout: bool,
    ) -> Result<CursorPage<ContentPermission>> {
        content.require(WITH_PERMISSIONS, "permissions of its own")?;
        let query = lockout(allow_self_lockout);
        let body = json!({ "permissions": permissions });
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "permissions",
        ];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Replaces every permission given on an item itself. `PUT
    /// /wiki/api/v2/{kind}/{id}/permissions`.
    ///
    /// Whoever is not in the list loses what they had. The reply holds the first 250
    /// permissions.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no permissions of
    /// its own, before anything is sent. Otherwise whatever the transport returns.
    pub async fn replace_permissions(
        &self,
        content: ContentRef<'_>,
        permissions: &[ContentPermissionInput],
        allow_self_lockout: bool,
    ) -> Result<CursorPage<ContentPermission>> {
        content.require(WITH_PERMISSIONS, "permissions of its own")?;
        let query = lockout(allow_self_lockout);
        let body = json!({ "permissions": permissions });
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "permissions",
        ];
        self.transport
            .store(
                TransportRequest::new(Method::PUT, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Takes permissions off an item. `DELETE /wiki/api/v2/{kind}/{id}/permissions`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no permissions of
    /// its own, before anything is sent. Otherwise whatever the transport returns.
    pub async fn remove_permissions(
        &self,
        content: ContentRef<'_>,
        removal: &PermissionRemoval,
        allow_self_lockout: bool,
    ) -> Result<()> {
        content.require(WITH_PERMISSIONS, "permissions of its own")?;
        let query = [removal.pairs(), lockout(allow_self_lockout)].concat();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "permissions",
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the levels of data classification the organization defined. `GET
    /// /wiki/api/v2/classification-levels`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_classification_levels(&self) -> Result<Vec<ClassificationLevel>> {
        let segments = ["wiki", "api", "v2", "classification-levels"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads how an item is classified. `GET
    /// /wiki/api/v2/{kind}/{id}/classification-level`.
    ///
    /// `status` picks the `current`, `draft` or `archived` form of a page or blog post.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no classification,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn get_classification(
        &self,
        content: ContentRef<'_>,
        status: Option<&str>,
    ) -> Result<ClassificationLevel> {
        content.require(WITH_CLASSIFICATION, "classification")?;
        let query = status
            .map(|status| ("status", status))
            .into_iter()
            .collect::<Vec<_>>();
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "classification-level",
        ];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Classifies an item. `PUT /wiki/api/v2/{kind}/{id}/classification-level`.
    ///
    /// `status` is `current` for what is published and `draft` for the draft.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no classification,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn set_classification(
        &self,
        content: ContentRef<'_>,
        level_id: &str,
        status: &str,
    ) -> Result<()> {
        content.require(WITH_CLASSIFICATION, "classification")?;
        let body = json!({ "id": level_id, "status": status });
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "classification-level",
        ];
        self.transport
            .apply(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Gives an item the default classification of its space. `POST
    /// /wiki/api/v2/{kind}/{id}/classification-level/reset`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a kind of content that has no classification,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn reset_classification(&self, content: ContentRef<'_>, status: &str) -> Result<()> {
        content.require(WITH_CLASSIFICATION, "classification")?;
        let body = json!({ "status": status });
        let segments = [
            "wiki",
            "api",
            "v2",
            content.kind().segment(),
            content.id(),
            "classification-level",
            "reset",
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }
}
