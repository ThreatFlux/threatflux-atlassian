//! Every Confluence call, against payloads shaped as Atlassian documents them.

mod common;

use common::Call;
use serde_json::{json, Value};
use threatflux_atlassian_sdk::adf::{AdfBlock, AdfDocument};
use threatflux_atlassian_sdk::confluence::{
    AllLabelsQuery, AttachmentOptions, AttachmentQuery, BlogPostQuery, BodyInput, CommentOptions,
    CommentQuery, Confluence, ContentKind, ContentPermissionInput, ContentPermissionQuery,
    ContentRef, ContentSearchQuery, ContentStateInput, ConversionOptions, CopyDestination,
    CopyPage, CopyPageTree, CreateBlogPost, CreateCustomContent, CreateDatabase, CreateFolder,
    CreatePage, CreateSmartLink, CreateSpace, CreateWhiteboard, CustomContentOptions,
    CustomContentQuery, DescendantQuery, LabelContentQuery, LabelInput, LabelQuery, ListQuery,
    LongTaskQuery, MovePosition, PageOptions, PageQuery, PermissionRemoval, Principal,
    PropertyQuery, RoleAssignmentInput, RoleAssignmentQuery, SpaceDescriptionInput, SpaceOptions,
    SpacePageQuery, SpaceQuery, SpaceRoleInput, SpaceRoleQuery, TaskQuery, TextSelection,
    ThumbnailOptions, TitleOptions, TreeItemOptions, UpdateBlogPost, UpdateCustomContent,
    UpdateInlineComment, UpdatePage, UpdateSpace, UploadOptions, UserSearchQuery, VersionInput,
    VersionQuery, WatchTarget, MAX_CONTENT_TYPES, MAX_PAGES_PER_ARCHIVE, MAX_USERS_PER_LOOKUP,
};
use threatflux_atlassian_sdk::{AtlassianError, UploadFile};
use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

fn version() -> Value {
    json!({
        "createdAt": "2026-12-01T10:00:00.000Z", "message": "typo", "number": 19,
        "minorEdit": true, "authorId": "5b10a"
    })
}

fn page() -> Value {
    json!({
        "id": "123", "status": "current", "title": "Release notes", "spaceId": "98",
        "parentId": null, "parentType": null, "position": 57, "authorId": "5b10a",
        "ownerId": "5b10a", "lastOwnerId": null, "subtype": "live",
        "createdAt": "2026-12-01T09:00:00.000Z", "version": version(),
        "body": {"storage": {"representation": "storage", "value": "<p>Hi</p>"}},
        "labels": {
            "results": [{"id": "7", "name": "release", "prefix": "global"}],
            "meta": {"hasMore": true, "cursor": "c2"}, "_links": {"self": "/wiki/api/v2/pages/123/labels"}
        },
        "properties": {"results": [{"id": "1", "key": "k", "version": {}}], "meta": {"hasMore": false}},
        "operations": {"results": [{"operation": "read", "targetType": "page"}]},
        "likes": {"results": [{"accountId": "5b10b"}]},
        "versions": {"results": [version()]},
        "isFavoritedByCurrentUser": true,
        "_links": {"webui": "/spaces/DOCS/pages/123", "editui": "/pages/resumedraft", "tinyui": "/x/abc",
                   "base": "https://your-domain.atlassian.net/wiki"}
    })
}

fn blog_post() -> Value {
    json!({
        "id": "321", "status": "current", "title": "News", "spaceId": "98", "authorId": "5b10a",
        "createdAt": "2026-12-01T09:00:00.000Z", "version": version(),
        "body": {"storage": {}, "atlas_doc_format": {}},
        "_links": {"webui": "/spaces/DOCS/blog/321", "editui": "", "tinyui": ""}
    })
}

fn custom_content() -> Value {
    json!({
        "id": "55", "type": "forge:app:env:note", "status": "current", "title": "Note",
        "spaceId": "98", "pageId": "123", "blogPostId": null, "customContentId": null,
        "authorId": "5b10a", "createdAt": "2026-12-01T09:00:00.000Z", "version": version(),
        "body": {"raw": {"representation": "raw", "value": "x"}}, "_links": {"webui": "/x"}
    })
}

fn tree_item(item_type: &str) -> Value {
    json!({
        "id": "77", "type": item_type, "status": "current", "title": "Plans", "parentId": "123",
        "parentType": "page", "position": 3, "authorId": "5b10a", "ownerId": "5b10a",
        "createdAt": "2026-12-01T09:00:00.000Z", "spaceId": "98", "version": version(),
        "embedUrl": "https://example.test/plan",
        "_links": {"base": "https://your-domain.atlassian.net/wiki"}
    })
}

fn comment() -> Value {
    json!({
        "id": "900", "status": "current", "title": "Re: Release notes", "pageId": "123",
        "parentCommentId": null, "version": version(),
        "body": {"storage": {"representation": "storage", "value": "<p>Yes</p>"}},
        "resolutionLastModifierId": "5b10a", "resolutionLastModifiedAt": "2026-12-02T09:00:00.000Z",
        "resolutionStatus": "open",
        "properties": {
            "results": [{"id": "1", "key": "k", "version": {}}],
            "meta": {"hasMore": true, "cursor": "c"}, "_links": {"self": ""},
            "inlineMarkerRef": "marker", "inlineOriginalSelection": "broke"
        },
        "likes": {"results": [], "meta": {"hasMore": false}},
        "_links": {"base": "https://your-domain.atlassian.net/wiki"}
    })
}

fn attachment() -> Value {
    json!({
        "id": "att456", "status": "current", "title": "plan.pdf",
        "createdAt": "2026-12-01T09:00:00.000Z", "pageId": "123", "mediaType": "application/pdf",
        "mediaTypeDescription": null, "comment": "first draft", "fileId": "f-1", "fileSize": 28,
        "webuiLink": "/w", "downloadLink": "/download/attachments/123/plan.pdf",
        "version": version(), "_links": {"webui": "/w", "download": "/d"}
    })
}

fn space() -> Value {
    json!({
        "id": "98", "key": "DOCS", "name": "Docs", "type": "global", "status": "current",
        "authorId": "5b10a", "spaceOwnerId": "5b10a", "currentActiveAlias": "docs",
        "createdAt": "2026-12-01T09:00:00.000Z", "homepageId": "100",
        "description": {"plain": {"representation": "plain", "value": "All docs"}, "view": {}},
        "icon": {"path": "/wiki/aa-avatar/1", "apiDownloadLink": "/wiki/rest/1"},
        "permissions": {"results": [{
            "id": "3", "principal": {"type": "group", "id": "g-1"},
            "operation": {"key": "create", "targetType": "page"}
        }]},
        "_links": {"webui": "/spaces/DOCS"}
    })
}

fn long_task_ref() -> Value {
    json!({"ari": "ari:cloud:confluence::task/1", "id": "1180606",
           "links": {"status": "/rest/api/longtask/1180606"}})
}

/// A list with one item and a next page.
fn list_of(item: &Value) -> Value {
    json!({
        "results": [item],
        "_links": {
            "next": "/wiki/api/v2/things?limit=1&cursor=eyJpZCI6IjEifQ%3D%3D",
            "base": "https://your-domain.atlassian.net/wiki"
        }
    })
}

const NEXT: Option<&str> = Some("eyJpZCI6IjEifQ==");

fn body() -> BodyInput {
    BodyInput::storage("<p>Hi</p>")
}

fn body_json() -> Value {
    json!({"representation": "storage", "value": "<p>Hi</p>"})
}

#[tokio::test]
async fn pages_are_listed_by_site_space_and_label() {
    let pages = Call::new("GET", "/wiki/api/v2/pages")
        .query(&[
            ("id", "1,2"),
            ("space-id", "98,99"),
            ("status", "current"),
            ("status", "archived"),
            ("title", "Release notes"),
            ("subtype", "live"),
            ("body-format", "storage"),
            ("sort", "-modified-date"),
            ("cursor", "abc"),
            ("limit", "5"),
        ])
        .reply(list_of(&page()))
        .check(|client| async move {
            let query = PageQuery::new()
                .with_id(["1", "2"])
                .with_space_id(["98", "99"])
                .with_status(["current", "archived"])
                .with_title("Release notes")
                .with_subtype("live")
                .with_body_format("storage")
                .with_sort("-modified-date")
                .with_cursor("abc")
                .with_limit(5);
            client.confluence().list_pages(&query).await
        })
        .await;
    assert_eq!(pages.next_cursor().as_deref(), NEXT);
    let page = &pages.results[0];
    assert_eq!(page.title.as_deref(), Some("Release notes"));
    assert_eq!(page.parent_id, None);
    assert_eq!(page.position, Some(57));

    let last = Call::new("GET", "/wiki/api/v2/spaces/98/pages")
        .query(&[("depth", "root"), ("status", "trashed"), ("limit", "250")])
        .reply(json!({"results": [], "_links": {"base": "https://your-domain.atlassian.net/wiki"}}))
        .check(|client| async move {
            let query = SpacePageQuery::new()
                .with_depth("root")
                .with_status(["trashed"])
                .with_limit(250);
            client.confluence().list_space_pages("98", &query).await
        })
        .await;
    assert_eq!(last.next_cursor(), None);

    let labelled = Call::new("GET", "/wiki/api/v2/labels/7/pages")
        .query(&[("space-id", "98"), ("sort", "title")])
        .reply(json!({"results": null}))
        .check(|client| async move {
            let query = LabelContentQuery::new()
                .with_space_id(["98"])
                .with_sort("title");
            client.confluence().list_label_pages("7", &query).await
        })
        .await;
    assert_eq!(labelled.results, []);
    assert_eq!(labelled.next_cursor(), None);
}

/// Confluence filters a page of results by what the caller may see, so a page can come
/// back empty with more behind it.
#[tokio::test]
async fn an_empty_page_with_a_next_link_is_not_the_last_one() {
    let mut reply = list_of(&page());
    reply["results"] = json!([]);
    let pages = Call::new("GET", "/wiki/api/v2/pages")
        .reply(reply)
        .check(|client| async move { client.confluence().list_pages(&PageQuery::new()).await })
        .await;
    assert_eq!(pages.next_cursor().as_deref(), NEXT);
}

#[tokio::test]
async fn a_page_is_read_with_what_was_asked_for() {
    let page = Call::new("GET", "/wiki/api/v2/pages/123")
        .query(&[
            ("body-format", "atlas_doc_format"),
            ("get-draft", "false"),
            ("status", "current"),
            ("version", "19"),
            ("include-labels", "true"),
            ("include-properties", "true"),
            ("include-operations", "true"),
            ("include-likes", "true"),
            ("include-versions", "true"),
            ("include-version", "true"),
            ("include-favorited-by-current-user-status", "true"),
            ("include-webresources", "false"),
            ("include-collaborators", "false"),
        ])
        .reply(page())
        .check(|client| async move {
            let options = PageOptions::new()
                .with_body_format("atlas_doc_format")
                .with_get_draft(false)
                .with_status(["current"])
                .with_version(19)
                .with_include_labels(true)
                .with_include_properties(true)
                .with_include_operations(true)
                .with_include_likes(true)
                .with_include_versions(true)
                .with_include_version(true)
                .with_include_favorited_by_current_user_status(true)
                .with_include_webresources(false)
                .with_include_collaborators(false);
            client.confluence().get_page("123", &options).await
        })
        .await;
    let labels = page.labels.expect("labels");
    assert!(labels.has_more());
    assert_eq!(labels.results[0].name, "release");
    assert!(!page.properties.expect("properties").has_more());
    assert!(!page.operations.expect("operations").has_more());
    assert_eq!(page.likes.expect("likes").results[0].account_id, "5b10b");
    assert_eq!(page.versions.expect("versions").results[0].number, Some(19));
    assert_eq!(page.is_favorited_by_current_user, Some(true));
    let links = page.links.expect("links");
    assert_eq!(links.webui.as_deref(), Some("/spaces/DOCS/pages/123"));
}

#[tokio::test]
async fn pages_are_created_changed_and_deleted() {
    Call::new("POST", "/wiki/api/v2/pages")
        .query(&[
            ("private", "true"),
            ("root-level", "true"),
            ("embedded", "false"),
        ])
        .body(json!({
            "spaceId": "98", "status": "draft", "title": "Release notes", "parentId": "100",
            "body": body_json(), "subtype": "live"
        }))
        .reply(page())
        .check(|client| async move {
            let request = CreatePage::new("98")
                .with_status("draft")
                .with_title("Release notes")
                .with_parent_id("100")
                .with_body(body())
                .with_subtype("live")
                .with_private(true)
                .with_root_level(true)
                .with_embedded(false);
            client.confluence().create_page(&request).await
        })
        .await;

    Call::new("PUT", "/wiki/api/v2/pages/123")
        .body(json!({
            "id": "123", "status": "current", "title": "Release notes", "parentId": "101",
            "ownerId": "5b10b", "body": body_json(), "version": {"number": 20, "message": "typo"}
        }))
        .reply(page())
        .check(|client| async move {
            let version = VersionInput::new(20).with_message("typo");
            let change = UpdatePage::new("Release notes", body(), version)
                .with_parent_id("101")
                .with_owner_id("5b10b");
            client.confluence().update_page("123", &change).await
        })
        .await;

    Call::new("PUT", "/wiki/api/v2/pages/123")
        .body(json!({
            "id": "123", "status": "draft", "title": "T", "body": body_json(),
            "version": {"number": 1}
        }))
        .reply(page())
        .check(|client| async move {
            let change = UpdatePage::new("T", body(), VersionInput::new(1)).with_status("draft");
            client.confluence().update_page("123", &change).await
        })
        .await;

    Call::new("PUT", "/wiki/api/v2/pages/123/title")
        .body(json!({"title": "Notes", "status": "current"}))
        .reply(page())
        .check(|client| async move {
            client
                .confluence()
                .rename_page("123", "Notes", "current")
                .await
        })
        .await;

    Call::new("DELETE", "/wiki/api/v2/pages/123")
        .check(|client| async move { client.confluence().delete_page("123").await })
        .await;
    Call::new("DELETE", "/wiki/api/v2/pages/123")
        .query(&[("draft", "true")])
        .check(|client| async move { client.confluence().delete_page_draft("123").await })
        .await;
    Call::new("DELETE", "/wiki/api/v2/pages/123")
        .query(&[("purge", "true")])
        .check(|client| async move { client.confluence().purge_page("123").await })
        .await;
}

#[tokio::test]
async fn pages_are_moved() {
    for (position, path) in [
        (
            MovePosition::Before,
            "/wiki/rest/api/content/123/move/before/124",
        ),
        (
            MovePosition::After,
            "/wiki/rest/api/content/123/move/after/124",
        ),
        (
            MovePosition::Append,
            "/wiki/rest/api/content/123/move/append/124",
        ),
    ] {
        let moved = Call::new("PUT", path)
            .reply(json!({"pageId": "123"}))
            .check(
                |client| async move { client.confluence().move_page("123", position, "124").await },
            )
            .await;
        assert_eq!(moved.page_id, "123");
    }
}

#[tokio::test]
async fn a_document_is_sent_and_read_as_text_in_json() {
    let document = AdfDocument::new([AdfBlock::paragraph_text("Nothing broke.")]);
    let input = BodyInput::document(document.clone()).expect("a valid document");
    assert_eq!(input.representation, "atlas_doc_format");
    assert_eq!(
        serde_json::from_str::<Value>(&input.value).expect("JSON"),
        json!({"type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": "Nothing broke."}]}
        ]})
    );
    assert_eq!(BodyInput::document("Nothing broke.").expect("text"), input);
    assert_eq!(BodyInput::wiki("h1. Hi").representation, "wiki");

    let mut reply = page();
    reply["body"] = json!({"atlas_doc_format": {
        "representation": "atlas_doc_format", "value": input.value
    }});
    let page = Call::new("GET", "/wiki/api/v2/pages/123")
        .reply(reply)
        .check(|client| async move {
            client
                .confluence()
                .get_page("123", &PageOptions::new())
                .await
        })
        .await;
    let read = page.body.expect("a body").document().expect("a document");
    assert_eq!(read, Some(document));

    let mut reply = blog_post();
    reply["body"] = json!({"atlas_doc_format": {"value": "not a document"}});
    let post = Call::new("GET", "/wiki/api/v2/blogposts/321")
        .reply(reply)
        .check(|client| async move {
            client
                .confluence()
                .get_blog_post("321", &PageOptions::new())
                .await
        })
        .await;
    assert!(post.body.expect("a body").document().is_err());
}

#[tokio::test]
async fn blog_posts_are_listed_read_created_changed_and_deleted() {
    let posts = Call::new("GET", "/wiki/api/v2/blogposts")
        .query(&[("id", "321"), ("space-id", "98"), ("sort", "-created-date")])
        .reply(list_of(&blog_post()))
        .check(|client| async move {
            let query = BlogPostQuery::new()
                .with_id(["321"])
                .with_space_id(["98"])
                .with_sort("-created-date");
            client.confluence().list_blog_posts(&query).await
        })
        .await;
    assert_eq!(posts.results[0].id, "321");
    assert_eq!(posts.next_cursor().as_deref(), NEXT);

    Call::new("GET", "/wiki/api/v2/spaces/98/blogposts")
        .query(&[
            ("status", "trashed"),
            ("title", "News"),
            ("body-format", "storage"),
        ])
        .reply(list_of(&blog_post()))
        .check(|client| async move {
            let query = BlogPostQuery::new()
                .with_status(["trashed"])
                .with_title("News")
                .with_body_format("storage");
            client
                .confluence()
                .list_space_blog_posts("98", &query)
                .await
        })
        .await;
    Call::new("GET", "/wiki/api/v2/labels/7/blogposts")
        .query(&[("cursor", "c"), ("limit", "2")])
        .reply(list_of(&blog_post()))
        .check(|client| async move {
            let query = LabelContentQuery::new().with_cursor("c").with_limit(2);
            client.confluence().list_label_blog_posts("7", &query).await
        })
        .await;

    Call::new("POST", "/wiki/api/v2/blogposts")
        .query(&[("private", "true")])
        .body(json!({
            "spaceId": "98", "title": "News", "body": body_json(),
            "createdAt": "2026-12-01T09:00:00.000Z"
        }))
        .reply(blog_post())
        .check(|client| async move {
            let request = CreateBlogPost::new("98")
                .with_title("News")
                .with_body(body())
                .with_created_at("2026-12-01T09:00:00.000Z")
                .with_private(true);
            client.confluence().create_blog_post(&request).await
        })
        .await;
    Call::new("PUT", "/wiki/api/v2/blogposts/321")
        .body(json!({
            "id": "321", "status": "current", "title": "News", "body": body_json(),
            "version": {"number": 2}
        }))
        .reply(blog_post())
        .check(|client| async move {
            let change = UpdateBlogPost::new("News", body(), VersionInput::new(2));
            client.confluence().update_blog_post("321", &change).await
        })
        .await;
    Call::new("DELETE", "/wiki/api/v2/blogposts/321")
        .check(|client| async move { client.confluence().delete_blog_post("321").await })
        .await;
    Call::new("DELETE", "/wiki/api/v2/blogposts/321")
        .query(&[("draft", "true")])
        .check(|client| async move { client.confluence().delete_blog_post_draft("321").await })
        .await;
    Call::new("DELETE", "/wiki/api/v2/blogposts/321")
        .query(&[("purge", "true")])
        .check(|client| async move { client.confluence().purge_blog_post("321").await })
        .await;
}

#[tokio::test]
async fn custom_content_is_listed_by_type() {
    let found = Call::new("GET", "/wiki/api/v2/custom-content")
        .query(&[
            ("type", "forge:app:env:note"),
            ("id", "55"),
            ("body-format", "raw"),
        ])
        .reply(list_of(&custom_content()))
        .check(|client| async move {
            let query = CustomContentQuery::new()
                .with_id(["55"])
                .with_body_format("raw");
            client
                .confluence()
                .list_custom_content("forge:app:env:note", &query)
                .await
        })
        .await;
    let content = &found.results[0];
    assert_eq!(content.content_type.as_deref(), Some("forge:app:env:note"));
    let raw = content.body.as_ref().and_then(|body| body.raw.as_ref());
    assert_eq!(raw.and_then(|raw| raw.value.as_deref()), Some("x"));

    for (on, path) in [
        (
            ContentRef::page("123"),
            "/wiki/api/v2/pages/123/custom-content",
        ),
        (
            ContentRef::blog_post("321"),
            "/wiki/api/v2/blogposts/321/custom-content",
        ),
    ] {
        Call::new("GET", path)
            .query(&[("type", "note"), ("limit", "3")])
            .reply(list_of(&custom_content()))
            .check(|client| async move {
                let query = CustomContentQuery::new().with_limit(3);
                client
                    .confluence()
                    .list_custom_content_in(on, "note", &query)
                    .await
            })
            .await;
    }
    Call::new("GET", "/wiki/api/v2/spaces/98/custom-content")
        .query(&[("type", "note")])
        .reply(list_of(&custom_content()))
        .check(|client| async move {
            client
                .confluence()
                .list_space_custom_content("98", "note", &CustomContentQuery::new())
                .await
        })
        .await;
    let children = Call::new("GET", "/wiki/api/v2/custom-content/55/children")
        .reply(list_of(&json!({
            "id": "56", "status": "current", "title": "Below", "type": "note", "spaceId": "98"
        })))
        .check(|client| async move {
            client
                .confluence()
                .list_custom_content_children("55", &ListQuery::new())
                .await
        })
        .await;
    assert_eq!(children.results[0].entry_type.as_deref(), Some("note"));
}

#[tokio::test]
async fn custom_content_is_read_created_changed_and_deleted() {
    Call::new("GET", "/wiki/api/v2/custom-content/55")
        .query(&[
            ("body-format", "raw"),
            ("version", "2"),
            ("include-labels", "true"),
        ])
        .reply(custom_content())
        .check(|client| async move {
            let options = CustomContentOptions::new()
                .with_body_format("raw")
                .with_version(2)
                .with_include_labels(true);
            client.confluence().get_custom_content("55", &options).await
        })
        .await;
    Call::new("POST", "/wiki/api/v2/custom-content")
        .body(json!({
            "type": "note", "title": "Note", "pageId": "123",
            "body": {"representation": "raw", "value": "x"}
        }))
        .reply(custom_content())
        .check(|client| async move {
            let request = CreateCustomContent::new("note", "Note", BodyInput::new("raw", "x"))
                .with_page_id("123");
            client.confluence().create_custom_content(&request).await
        })
        .await;
    Call::new("PUT", "/wiki/api/v2/custom-content/55")
        .body(json!({
            "id": "55", "type": "note", "status": "current", "title": "Note",
            "body": body_json(), "version": {"number": 3}
        }))
        .reply(custom_content())
        .check(|client| async move {
            let change = UpdateCustomContent::new("note", "Note", body(), VersionInput::new(3));
            client
                .confluence()
                .update_custom_content("55", &change)
                .await
        })
        .await;
    Call::new("DELETE", "/wiki/api/v2/custom-content/55")
        .check(|client| async move { client.confluence().delete_custom_content("55").await })
        .await;
    Call::new("DELETE", "/wiki/api/v2/custom-content/55")
        .query(&[("purge", "true")])
        .check(|client| async move { client.confluence().purge_custom_content("55").await })
        .await;
}

#[tokio::test]
async fn folders_boards_and_links_are_created() {
    let folder = Call::new("POST", "/wiki/api/v2/folders")
        .body(json!({"spaceId": "98", "title": "Plans", "parentId": "123"}))
        .reply(tree_item("folder"))
        .check(|client| async move {
            let request = CreateFolder::new("98")
                .with_title("Plans")
                .with_parent_id("123");
            client.confluence().create_folder(&request).await
        })
        .await;
    assert_eq!(folder.item_type.as_deref(), Some("folder"));
    Call::new("POST", "/wiki/api/v2/whiteboards")
        .query(&[("private", "true")])
        .body(json!({
            "spaceId": "98", "templateKey": "2x2-prioritization", "locale": "de-DE"
        }))
        .reply(tree_item("whiteboard"))
        .check(|client| async move {
            let request = CreateWhiteboard::new("98")
                .with_template_key("2x2-prioritization")
                .with_locale("de-DE")
                .with_private(true);
            client.confluence().create_whiteboard(&request).await
        })
        .await;
    Call::new("POST", "/wiki/api/v2/databases")
        .body(json!({"spaceId": "98", "title": "Plans"}))
        .reply(tree_item("database"))
        .check(|client| async move {
            let request = CreateDatabase::new("98").with_title("Plans");
            client.confluence().create_database(&request).await
        })
        .await;
    let link = Call::new("POST", "/wiki/api/v2/embeds")
        .body(json!({"spaceId": "98", "embedUrl": "https://example.test/plan"}))
        .reply(tree_item("embed"))
        .check(|client| async move {
            let request = CreateSmartLink::new("98", "https://example.test/plan");
            client.confluence().create_smart_link(&request).await
        })
        .await;
    assert_eq!(link.embed_url.as_deref(), Some("https://example.test/plan"));
}

#[tokio::test]
async fn the_page_tree_is_read_from_any_item_in_it() {
    let boards = [
        (ContentRef::folder("77"), "/wiki/api/v2/folders/77"),
        (ContentRef::whiteboard("77"), "/wiki/api/v2/whiteboards/77"),
        (ContentRef::database("77"), "/wiki/api/v2/databases/77"),
        (ContentRef::smart_link("77"), "/wiki/api/v2/embeds/77"),
    ];
    for (item, path) in boards {
        Call::new("GET", path)
            .query(&[
                ("include-direct-children", "true"),
                ("include-properties", "true"),
            ])
            .reply(tree_item("x"))
            .check(|client| async move {
                let options = TreeItemOptions::new()
                    .with_include_direct_children(true)
                    .with_include_properties(true);
                client.confluence().get_tree_item(item, &options).await
            })
            .await;
        Call::new("DELETE", path)
            .check(|client| async move { client.confluence().delete_tree_item(item).await })
            .await;
    }

    let children = Call::new("GET", "/wiki/api/v2/pages/123/direct-children")
        .query(&[("sort", "child-position"), ("limit", "10")])
        .reply(list_of(&json!({
            "id": "77", "status": "current", "title": "Plans", "type": "folder",
            "spaceId": "98", "childPosition": 4
        })))
        .check(|client| async move {
            let query = ListQuery::new().with_sort("child-position").with_limit(10);
            client
                .confluence()
                .list_children(ContentRef::page("123"), &query)
                .await
        })
        .await;
    assert_eq!(children.results[0].child_position, Some(4));

    let below = Call::new("GET", "/wiki/api/v2/folders/77/descendants")
        .query(&[("depth", "10"), ("cursor", "c")])
        .reply(list_of(&json!({
            "id": "78", "status": "current", "title": "2027", "type": "page",
            "parentId": "77", "depth": 1, "childPosition": 0
        })))
        .check(|client| async move {
            let query = DescendantQuery::new().with_depth(10).with_cursor("c");
            client
                .confluence()
                .list_descendants(ContentRef::folder("77"), &query)
                .await
        })
        .await;
    assert_eq!(below.results[0].parent_id.as_deref(), Some("77"));

    let above = Call::new("GET", "/wiki/api/v2/pages/123/ancestors")
        .query(&[("limit", "5")])
        .reply(json!({"results": [{"id": "100", "type": "page"}]}))
        .check(|client| async move {
            client
                .confluence()
                .list_ancestors(ContentRef::page("123"), Some(5))
                .await
        })
        .await;
    assert_eq!(above.results[0].id, "100");
    assert_eq!(above.next_cursor(), None);
}

#[tokio::test]
async fn footer_comments_are_listed() {
    let query = CommentQuery::new()
        .with_body_format("storage")
        .with_sort("-created-date")
        .with_limit(2);
    for (on, path) in [
        (
            ContentRef::page("1"),
            "/wiki/api/v2/pages/1/footer-comments",
        ),
        (
            ContentRef::blog_post("1"),
            "/wiki/api/v2/blogposts/1/footer-comments",
        ),
        (
            ContentRef::attachment("att1"),
            "/wiki/api/v2/attachments/att1/footer-comments",
        ),
        (
            ContentRef::custom_content("1"),
            "/wiki/api/v2/custom-content/1/footer-comments",
        ),
    ] {
        let query = query.clone();
        let comments = Call::new("GET", path)
            .query(&[
                ("body-format", "storage"),
                ("sort", "-created-date"),
                ("limit", "2"),
            ])
            .reply(list_of(&comment()))
            .check(
                |client| async move { client.confluence().list_footer_comments(on, &query).await },
            )
            .await;
        assert_eq!(comments.next_cursor().as_deref(), NEXT);
    }
}

#[tokio::test]
async fn inline_comments_are_listed_with_the_place_they_mark() {
    for (on, path) in [
        (
            ContentRef::page("1"),
            "/wiki/api/v2/pages/1/inline-comments",
        ),
        (
            ContentRef::blog_post("1"),
            "/wiki/api/v2/blogposts/1/inline-comments",
        ),
    ] {
        let comments = Call::new("GET", path)
            .query(&[
                ("status", "current"),
                ("resolution-status", "open"),
                ("resolution-status", "reopened"),
            ])
            .reply(list_of(&comment()))
            .check(|client| async move {
                let query = CommentQuery::new()
                    .with_status(["current"])
                    .with_resolution_status(["open", "reopened"]);
                client.confluence().list_inline_comments(on, &query).await
            })
            .await;
        let place = comments.results[0].properties.as_ref().expect("properties");
        assert_eq!(place.inline_original_selection.as_deref(), Some("broke"));
    }
}

#[tokio::test]
async fn one_comment_and_its_replies_are_read_and_deleted() {
    Call::new("GET", "/wiki/api/v2/footer-comments")
        .reply(list_of(&comment()))
        .check(|client| async move {
            client
                .confluence()
                .list_all_footer_comments(&CommentQuery::new())
                .await
        })
        .await;
    Call::new("GET", "/wiki/api/v2/inline-comments")
        .reply(list_of(&comment()))
        .check(|client| async move {
            client
                .confluence()
                .list_all_inline_comments(&CommentQuery::new())
                .await
        })
        .await;
    for (on, replies, one) in [
        (
            ContentRef::footer_comment("900"),
            "/wiki/api/v2/footer-comments/900/children",
            "/wiki/api/v2/footer-comments/900",
        ),
        (
            ContentRef::inline_comment("900"),
            "/wiki/api/v2/inline-comments/900/children",
            "/wiki/api/v2/inline-comments/900",
        ),
    ] {
        Call::new("GET", replies)
            .reply(list_of(&comment()))
            .check(|client| async move {
                client
                    .confluence()
                    .list_comment_replies(on, &CommentQuery::new())
                    .await
            })
            .await;
        let read = Call::new("GET", one)
            .query(&[
                ("body-format", "view"),
                ("version", "2"),
                ("include-likes", "true"),
            ])
            .reply(comment())
            .check(|client| async move {
                let options = CommentOptions::new()
                    .with_body_format("view")
                    .with_version(2)
                    .with_include_likes(true);
                client.confluence().get_comment(on, &options).await
            })
            .await;
        assert_eq!(read.resolution_status.as_deref(), Some("open"));
        let properties = read.properties.expect("properties");
        assert_eq!(properties.inline_marker_ref.as_deref(), Some("marker"));
        assert_eq!(properties.results[0].key.as_deref(), Some("k"));
        Call::new("DELETE", one)
            .check(|client| async move { client.confluence().delete_comment(on).await })
            .await;
    }
}

#[tokio::test]
async fn footer_comments_are_written_on_anything_that_takes_them() {
    for (on, member) in [
        (ContentRef::page("1"), "pageId"),
        (ContentRef::blog_post("1"), "blogPostId"),
        (ContentRef::attachment("1"), "attachmentId"),
        (ContentRef::custom_content("1"), "customContentId"),
        (ContentRef::footer_comment("1"), "parentCommentId"),
    ] {
        let mut expected = json!({"body": body_json()});
        expected[member] = json!("1");
        Call::new("POST", "/wiki/api/v2/footer-comments")
            .body(expected)
            .reply(comment())
            .check(|client| async move {
                client.confluence().create_footer_comment(on, &body()).await
            })
            .await;
    }
    Call::new("PUT", "/wiki/api/v2/footer-comments/900")
        .body(json!({"version": {"number": 2}, "body": body_json()}))
        .reply(comment())
        .check(|client| async move {
            client
                .confluence()
                .update_footer_comment("900", &body(), &VersionInput::new(2))
                .await
        })
        .await;
}

#[tokio::test]
async fn inline_comments_name_the_text_they_are_on() {
    Call::new("POST", "/wiki/api/v2/inline-comments")
        .body(json!({
            "pageId": "123", "body": body_json(),
            "inlineCommentProperties": {
                "textSelection": "broke", "textSelectionMatchCount": 2, "textSelectionMatchIndex": 1
            }
        }))
        .reply(comment())
        .check(|client| async move {
            let selection = TextSelection::new("broke", 2, 1);
            client
                .confluence()
                .create_inline_comment(ContentRef::page("123"), &body(), Some(&selection))
                .await
        })
        .await;
    Call::new("POST", "/wiki/api/v2/inline-comments")
        .body(json!({"parentCommentId": "900", "body": body_json()}))
        .reply(comment())
        .check(|client| async move {
            client
                .confluence()
                .create_inline_comment(ContentRef::inline_comment("900"), &body(), None)
                .await
        })
        .await;
    Call::new("PUT", "/wiki/api/v2/inline-comments/900")
        .body(json!({"version": {"number": 2}, "resolved": true}))
        .reply(comment())
        .check(|client| async move {
            let change = UpdateInlineComment::new(VersionInput::new(2)).with_resolved(true);
            client
                .confluence()
                .update_inline_comment("900", &change)
                .await
        })
        .await;
}

#[tokio::test]
async fn attachments_are_listed_read_and_deleted() {
    let files = Call::new("GET", "/wiki/api/v2/attachments")
        .query(&[
            ("status", "current"),
            ("mediaType", "application/pdf"),
            ("filename", "plan.pdf"),
            ("sort", "-modified-date"),
        ])
        .reply(list_of(&attachment()))
        .check(|client| async move {
            let query = AttachmentQuery::new()
                .with_status(["current"])
                .with_media_type("application/pdf")
                .with_filename("plan.pdf")
                .with_sort("-modified-date");
            client.confluence().list_all_attachments(&query).await
        })
        .await;
    assert_eq!(files.results[0].file_size, Some(28));
    for (on, path) in [
        (ContentRef::page("1"), "/wiki/api/v2/pages/1/attachments"),
        (
            ContentRef::blog_post("1"),
            "/wiki/api/v2/blogposts/1/attachments",
        ),
        (
            ContentRef::custom_content("1"),
            "/wiki/api/v2/custom-content/1/attachments",
        ),
    ] {
        Call::new("GET", path)
            .reply(list_of(&attachment()))
            .check(|client| async move {
                client
                    .confluence()
                    .list_attachments(on, &AttachmentQuery::new())
                    .await
            })
            .await;
    }
    Call::new("GET", "/wiki/api/v2/labels/7/attachments")
        .reply(list_of(&attachment()))
        .check(|client| async move {
            client
                .confluence()
                .list_label_attachments("7", &ListQuery::new())
                .await
        })
        .await;
    let read = Call::new("GET", "/wiki/api/v2/attachments/att456")
        .query(&[("version", "2"), ("include-versions", "true")])
        .reply(attachment())
        .check(|client| async move {
            let options = AttachmentOptions::new()
                .with_version(2)
                .with_include_versions(true);
            client.confluence().get_attachment("att456", &options).await
        })
        .await;
    assert_eq!(read.id, "att456");
    Call::new("DELETE", "/wiki/api/v2/attachments/att456")
        .check(|client| async move { client.confluence().delete_attachment("att456").await })
        .await;
    Call::new("DELETE", "/wiki/api/v2/attachments/att456")
        .query(&[("purge", "true")])
        .check(|client| async move { client.confluence().purge_attachment("att456").await })
        .await;
}

/// The reply to an upload, in the form of the first API.
fn uploaded() -> Value {
    json!({
        "results": [{"id": "att456", "type": "attachment", "status": "current", "title": "plan.txt",
                     "version": {"number": 1, "by": {"accountId": "5b10a"}},
                     "_links": {"webui": "/w", "download": "/d"}}],
        "start": 0, "limit": 25, "size": 1, "_links": {}
    })
}

#[tokio::test]
async fn files_are_uploaded_as_forms() {
    let options = UploadOptions::new()
        .with_comment("zwölf Seiten")
        .with_minor_edit(true)
        .with_status("draft");
    let path = "/wiki/rest/api/content/123/child/attachment";
    let first = options.clone();
    let (reply, request) = Call::new("POST", path)
        .query(&[("status", "draft")])
        .reply(uploaded())
        .exchange(|client| async move {
            let file = UploadFile::new("plan.txt", "the plan");
            client
                .confluence()
                .create_attachment("123", file, &first)
                .await
        })
        .await;
    assert_eq!(reply.results[0].id, "att456");
    assert_eq!(reply.results[0].other["version"]["number"], 1);
    assert_eq!(request.headers["x-atlassian-token"], "no-check");
    assert!(request.headers["content-type"].starts_with("multipart/form-data"));
    let form = request.body_text();
    for part in [
        "name=\"file\"; filename=\"plan.txt\"",
        "the plan",
        "name=\"minorEdit\"\r\n\r\ntrue",
        "Content-Type: text/plain; charset=utf-8",
        "zwölf Seiten",
    ] {
        assert!(form.contains(part), "{part} is missing from {form}");
    }

    let (_, request) = Call::new("PUT", path)
        .reply(uploaded())
        .exchange(|client| async move {
            let file = UploadFile::new("plan.txt", "the plan");
            client
                .confluence()
                .create_or_update_attachment("123", file, &UploadOptions::new())
                .await
        })
        .await;
    let form = request.body_text();
    assert!(form.contains("name=\"minorEdit\"\r\n\r\nfalse"), "{form}");
    assert!(!form.contains("name=\"comment\""), "{form}");

    let updated = Call::new(
        "POST",
        "/wiki/rest/api/content/123/child/attachment/att456/data",
    )
    .reply(uploaded()["results"][0].clone())
    .check(|client| async move {
        let file = UploadFile::new("plan.txt", "the new plan");
        client
            .confluence()
            .update_attachment_file("123", "att456", file, &options)
            .await
    })
    .await;
    assert_eq!(updated.title.as_deref(), Some("plan.txt"));
}

#[tokio::test]
async fn a_file_to_upload_is_read_from_disk() {
    let path = std::env::temp_dir().join(format!("confluence-upload-{}.txt", std::process::id()));
    std::fs::write(&path, "the plan").expect("a file");
    let file = UploadFile::read(&path).await;
    std::fs::remove_file(&path).expect("the file is removed");
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a name");
    assert_eq!(file.expect("a file"), UploadFile::new(name, "the plan"));
    assert!(matches!(
        UploadFile::read(&path).await,
        Err(AtlassianError::Io { .. })
    ));
    assert!(matches!(
        UploadFile::read("/").await,
        Err(AtlassianError::Validation { .. })
    ));
}

#[tokio::test]
async fn files_are_downloaded_through_the_redirect() {
    let mock = JiraMock::start().await;
    let path = "/wiki/rest/api/content/123/child/attachment/att456/download";
    mock.stub(
        "GET",
        path,
        Step::raw(302, b"", "text/plain").header("location", &mock.url("/media/1")),
    )
    .await;
    mock.stub(
        "GET",
        "/media/1",
        Step::raw(200, b"\x89PNG\xff", "image/png"),
    )
    .await;
    let client = common::client_for(&mock);
    let file = client
        .confluence()
        .download_attachment("123", "att456", Some(2))
        .await
        .expect("the file");
    assert_eq!(file, b"\x89PNG\xff");
    let sent = mock.journal().await;
    assert_eq!(sent[0].query.as_deref(), Some("version=2"));

    let path = "/wiki/api/v2/attachments/att456/thumbnail/download";
    mock.stub("GET", path, Step::raw(200, b"small", "image/png"))
        .await;
    let options = ThumbnailOptions::new()
        .with_version(2)
        .with_width(250)
        .with_height(150);
    let thumbnail = client
        .confluence()
        .download_thumbnail("att456", &options)
        .await
        .expect("the thumbnail");
    assert_eq!(thumbnail, b"small");
    let sent = mock.journal().await;
    let last = sent.last().and_then(|request| request.query.as_deref());
    assert_eq!(last, Some("version=2&width=250&height=150"));
}

#[tokio::test]
async fn labels_are_listed_added_and_removed() {
    let label = json!({"id": "7", "name": "release", "prefix": "global"});
    let reply = list_of(&label);
    let all = Call::new("GET", "/wiki/api/v2/labels")
        .query(&[
            ("label-id", "7,8"),
            ("prefix", "global,team"),
            ("sort", "name"),
        ])
        .reply(reply.clone())
        .check(|client| async move {
            let query = AllLabelsQuery::new()
                .with_label_id(["7", "8"])
                .with_prefix(["global", "team"])
                .with_sort("name");
            client.confluence().list_all_labels(&query).await
        })
        .await;
    assert_eq!(all.results[0].id, "7");
    for (on, path) in [
        (ContentRef::page("1"), "/wiki/api/v2/pages/1/labels"),
        (
            ContentRef::blog_post("1"),
            "/wiki/api/v2/blogposts/1/labels",
        ),
        (
            ContentRef::custom_content("1"),
            "/wiki/api/v2/custom-content/1/labels",
        ),
        (
            ContentRef::attachment("att1"),
            "/wiki/api/v2/attachments/att1/labels",
        ),
    ] {
        Call::new("GET", path)
            .query(&[("prefix", "team")])
            .reply(reply.clone())
            .check(|client| async move {
                let query = LabelQuery::new().with_prefix("team");
                client.confluence().list_labels(on, &query).await
            })
            .await;
    }
    Call::new("GET", "/wiki/api/v2/spaces/98/labels")
        .reply(reply.clone())
        .check(|client| async move {
            client
                .confluence()
                .list_space_labels("98", &LabelQuery::new())
                .await
        })
        .await;
    Call::new("GET", "/wiki/api/v2/spaces/98/content/labels")
        .reply(reply)
        .check(|client| async move {
            client
                .confluence()
                .list_space_content_labels("98", &LabelQuery::new())
                .await
        })
        .await;

    let added = Call::new("POST", "/wiki/rest/api/content/123/label")
        .body(json!([
            {"prefix": "global", "name": "release"},
            {"prefix": "team", "name": "blue"}
        ]))
        .reply(json!({
            "results": [{"prefix": "global", "name": "release", "id": "7", "label": "release"}],
            "start": 0, "limit": 200, "size": 1, "_links": {}
        }))
        .check(|client| async move {
            let labels = ["release".into(), LabelInput::new("team", "blue")];
            client.confluence().add_labels("123", &labels).await
        })
        .await;
    assert_eq!(added.results[0].name, "release");
    // The name goes into the query, where a slash is allowed.
    Call::new("DELETE", "/wiki/rest/api/content/123/label")
        .query(&[("name", "q4/2026")])
        .check(|client| async move { client.confluence().remove_label("123", "q4/2026").await })
        .await;
}

#[tokio::test]
async fn versions_are_listed_read_restored_and_deleted() {
    for (on, path, member) in [
        (
            ContentRef::page("1"),
            "/wiki/api/v2/pages/1/versions",
            "page",
        ),
        (
            ContentRef::blog_post("1"),
            "/wiki/api/v2/blogposts/1/versions",
            "blogpost",
        ),
        (
            ContentRef::custom_content("1"),
            "/wiki/api/v2/custom-content/1/versions",
            "custom",
        ),
        (
            ContentRef::attachment("1"),
            "/wiki/api/v2/attachments/1/versions",
            "attachment",
        ),
        (
            ContentRef::footer_comment("1"),
            "/wiki/api/v2/footer-comments/1/versions",
            "comment",
        ),
        (
            ContentRef::inline_comment("1"),
            "/wiki/api/v2/inline-comments/1/versions",
            "comment",
        ),
    ] {
        let mut item = version();
        item[member] =
            json!({"title": "Old title", "id": "1", "body": {"storage": {"value": "<p/>"}}});
        let versions = Call::new("GET", path)
            .query(&[
                ("sort", "-modified-date"),
                ("limit", "50"),
                ("body-format", "storage"),
            ])
            .reply(list_of(&item))
            .check(|client| async move {
                let query = VersionQuery::new()
                    .with_sort("-modified-date")
                    .with_limit(50)
                    .with_body_format("storage");
                client.confluence().list_versions(on, &query).await
            })
            .await;
        let content = versions.results[0].content.as_ref().expect(member);
        assert_eq!(content.title.as_deref(), Some("Old title"));
        assert_eq!(content.id.as_deref(), Some("1"));
    }
    let read = Call::new("GET", "/wiki/api/v2/pages/123/versions/18")
        .reply(json!({
            "number": 18, "authorId": "5b10a", "message": "", "createdAt": "2026-12-01T09:00:00.000Z",
            "minorEdit": false, "contentTypeModified": false, "collaborators": ["5b10a", "5b10b"],
            "prevVersion": 17, "nextVersion": 19
        }))
        .check(|client| async move {
            client
                .confluence()
                .get_version(ContentRef::page("123"), 18)
                .await
        })
        .await;
    assert_eq!((read.prev_version, read.next_version), (Some(17), Some(19)));
    assert_eq!(read.collaborators, ["5b10a", "5b10b"]);

    let restored = Call::new("POST", "/wiki/rest/api/content/123/version")
        .body(json!({
            "operationKey": "restore",
            "params": {"versionNumber": 18, "message": "back again", "restoreTitle": true}
        }))
        .reply(json!({
            "by": {"type": "known", "accountId": "5b10a"}, "when": "2026-12-03T09:00:00.000Z",
            "friendlyWhen": "just now", "message": "back again", "number": 20, "minorEdit": false,
            "collaborators": {"users": [], "userKeys": [], "_links": {}}, "contentTypeModified": false
        }))
        .check(|client| async move {
            client
                .confluence()
                .restore_version("123", 18, "back again", true)
                .await
        })
        .await;
    assert_eq!(restored.number, Some(20));
    assert_eq!(restored.other["by"]["accountId"], "5b10a");
    Call::new("DELETE", "/wiki/rest/api/content/123/version/18")
        .check(|client| async move { client.confluence().delete_version("123", 18).await })
        .await;
}

#[tokio::test]
async fn properties_are_kept_on_every_kind_of_content() {
    let property = json!({"id": "1", "key": "k", "value": {"on": true}, "version": version()});
    for (on, path) in [
        (ContentRef::page("1"), "/wiki/api/v2/pages/1/properties"),
        (
            ContentRef::blog_post("1"),
            "/wiki/api/v2/blogposts/1/properties",
        ),
        (
            ContentRef::custom_content("1"),
            "/wiki/api/v2/custom-content/1/properties",
        ),
        (
            ContentRef::attachment("1"),
            "/wiki/api/v2/attachments/1/properties",
        ),
        (ContentRef::folder("1"), "/wiki/api/v2/folders/1/properties"),
        (
            ContentRef::whiteboard("1"),
            "/wiki/api/v2/whiteboards/1/properties",
        ),
        (
            ContentRef::database("1"),
            "/wiki/api/v2/databases/1/properties",
        ),
        (
            ContentRef::smart_link("1"),
            "/wiki/api/v2/embeds/1/properties",
        ),
        (
            ContentRef::footer_comment("1"),
            "/wiki/api/v2/comments/1/properties",
        ),
        (
            ContentRef::inline_comment("1"),
            "/wiki/api/v2/comments/1/properties",
        ),
    ] {
        let properties = Call::new("GET", path)
            .query(&[("key", "k"), ("sort", "-key")])
            .reply(list_of(&property))
            .check(|client| async move {
                let query = PropertyQuery::new().with_key("k").with_sort("-key");
                client.confluence().list_properties(on, &query).await
            })
            .await;
        assert_eq!(properties.results[0].value, Some(json!({"on": true})));
        Call::new("POST", path)
            .body(json!({"key": "k", "value": {"on": true}}))
            .reply(property.clone())
            .check(|client| async move {
                client
                    .confluence()
                    .create_property(on, "k", &json!({"on": true}))
                    .await
            })
            .await;
    }
    let path = "/wiki/api/v2/pages/123/properties/1";
    let on = ContentRef::page("123");
    Call::new("GET", path)
        .reply(property.clone())
        .check(|client| async move { client.confluence().get_property(on, "1").await })
        .await;
    Call::new("PUT", path)
        .body(json!({"key": "k", "value": [1], "version": {"number": 20, "message": "m"}}))
        .reply(property)
        .check(|client| async move {
            let version = VersionInput::new(20).with_message("m");
            client
                .confluence()
                .update_property(on, "1", "k", &json!([1]), &version)
                .await
        })
        .await;
    Call::new("DELETE", path)
        .check(|client| async move { client.confluence().delete_property(on, "1").await })
        .await;
}

#[tokio::test]
async fn likes_are_counted_and_listed() {
    for (on, count, users) in [
        (
            ContentRef::page("1"),
            "/wiki/api/v2/pages/1/likes/count",
            "/wiki/api/v2/pages/1/likes/users",
        ),
        (
            ContentRef::blog_post("1"),
            "/wiki/api/v2/blogposts/1/likes/count",
            "/wiki/api/v2/blogposts/1/likes/users",
        ),
        (
            ContentRef::footer_comment("1"),
            "/wiki/api/v2/footer-comments/1/likes/count",
            "/wiki/api/v2/footer-comments/1/likes/users",
        ),
        (
            ContentRef::inline_comment("1"),
            "/wiki/api/v2/inline-comments/1/likes/count",
            "/wiki/api/v2/inline-comments/1/likes/users",
        ),
    ] {
        let likes = Call::new("GET", count)
            .reply(json!({"count": 16}))
            .check(|client| async move { client.confluence().count_likes(on).await })
            .await;
        assert_eq!(likes.count, 16);
        let users = Call::new("GET", users)
            .query(&[("cursor", "c"), ("limit", "4")])
            .reply(list_of(&json!({"accountId": "5b10b"})))
            .check(|client| async move {
                let query = ListQuery::new().with_cursor("c").with_limit(4);
                client.confluence().list_likes(on, &query).await
            })
            .await;
        assert_eq!(users.results[0].account_id, "5b10b");
    }
}

#[tokio::test]
async fn what_the_caller_may_do_is_listed() {
    let reply = json!({"operations": [{"operation": "read", "targetType": "page"}]});
    for (on, path) in [
        (
            ContentRef::attachment("1"),
            "/wiki/api/v2/attachments/1/operations",
        ),
        (
            ContentRef::smart_link("1"),
            "/wiki/api/v2/embeds/1/operations",
        ),
        (
            ContentRef::inline_comment("1"),
            "/wiki/api/v2/inline-comments/1/operations",
        ),
    ] {
        let permitted = Call::new("GET", path)
            .reply(reply.clone())
            .check(|client| async move { client.confluence().list_operations(on).await })
            .await;
        assert_eq!(permitted.operations[0].operation.as_deref(), Some("read"));
    }
    Call::new("GET", "/wiki/api/v2/spaces/98/operations")
        .reply(reply)
        .check(|client| async move { client.confluence().list_space_operations("98").await })
        .await;
}

#[tokio::test]
async fn restrictions_are_read_and_set() {
    let open = Call::new("GET", "/wiki/api/v2/folders/77/restriction-state")
        .reply(json!({"state": "OPEN"}))
        .check(|client| async move {
            client
                .confluence()
                .get_restriction_state(ContentRef::folder("77"))
                .await
        })
        .await;
    assert_eq!((open.state.as_str(), open.created_by), ("OPEN", None));
    let state = json!({
        "state": "VIEW_RESTRICTED", "createdAt": "2026-12-01T09:00:00.000Z",
        "createdBy": "5b10a", "createdByAaid": "5b10a"
    });
    Call::new("PUT", "/wiki/api/v2/pages/123/restriction-state")
        .body(json!({"state": "VIEW_RESTRICTED"}))
        .reply(state.clone())
        .check(|client| async move {
            client
                .confluence()
                .set_restriction_state(ContentRef::page("123"), "VIEW_RESTRICTED", false)
                .await
        })
        .await;
    Call::new("PUT", "/wiki/api/v2/pages/123/restriction-state")
        .query(&[("allow-self-lockout", "true")])
        .body(json!({"state": "VIEW_RESTRICTED"}))
        .reply(state)
        .check(|client| async move {
            client
                .confluence()
                .set_restriction_state(ContentRef::page("123"), "VIEW_RESTRICTED", true)
                .await
        })
        .await;
}

#[tokio::test]
async fn permissions_are_listed_given_and_taken() {
    const PATH: &str = "/wiki/api/v2/pages/123/permissions";
    let on = ContentRef::page("123");
    let reply = list_of(&json!({
        "operation": "read", "principal": {"principalType": "user", "principalId": "5b10a"},
        "createdAt": "2026-12-01T09:00:00.000Z", "createdBy": "5b10a", "createdByAaid": "5b10a"
    }));
    let permissions = Call::new("GET", PATH)
        .query(&[
            ("operation", "read"),
            ("principal-type", "user"),
            ("principal-id", "5b10a"),
        ])
        .reply(reply.clone())
        .check(|client| async move {
            let query = ContentPermissionQuery::new()
                .with_operation("read")
                .with_principal_type("user")
                .with_principal_id("5b10a");
            client.confluence().list_permissions(on, &query).await
        })
        .await;
    assert_eq!(permissions.results[0].principal, Principal::user("5b10a"));

    let wire = json!({"permissions": [{"operation": "update", "principals": [
        {"principalType": "user", "principalId": "5b10a"},
        {"principalType": "group", "principalId": "g-1"}
    ]}]});
    let input = || {
        [ContentPermissionInput::new(
            "update",
            [Principal::user("5b10a"), Principal::group("g-1")],
        )]
    };
    Call::new("POST", PATH)
        .body(wire.clone())
        .reply(reply.clone())
        .check(|client| async move {
            client
                .confluence()
                .add_permissions(on, &input(), false)
                .await
        })
        .await;
    Call::new("PUT", PATH)
        .query(&[("allow-self-lockout", "true")])
        .body(wire)
        .reply(reply)
        .check(|client| async move {
            client
                .confluence()
                .replace_permissions(on, &input(), true)
                .await
        })
        .await;

    Call::new("DELETE", PATH)
        .check(|client| async move {
            client
                .confluence()
                .remove_permissions(on, &PermissionRemoval::Everything, false)
                .await
        })
        .await;
    Call::new("DELETE", PATH)
        .query(&[("principal-type", "group"), ("principal-id", "g-1")])
        .check(|client| async move {
            let removal = PermissionRemoval::Principal(Principal::group("g-1"));
            client
                .confluence()
                .remove_permissions(on, &removal, false)
                .await
        })
        .await;
    Call::new("DELETE", PATH)
        .query(&[
            ("operation", "read"),
            ("principal-type", "user"),
            ("principal-id", "5b10a"),
            ("allow-self-lockout", "true"),
        ])
        .check(|client| async move {
            let removal = PermissionRemoval::Operation("read".into(), Principal::user("5b10a"));
            client
                .confluence()
                .remove_permissions(on, &removal, true)
                .await
        })
        .await;
}

fn classification() -> Value {
    json!({
        "id": "ari:1", "status": "PUBLISHED", "order": 45, "name": "Secret", "description": "",
        "guideline": "", "color": "RED"
    })
}

#[tokio::test]
async fn content_and_spaces_are_classified() {
    // This list has no envelope.
    let levels = Call::new("GET", "/wiki/api/v2/classification-levels")
        .reply(json!([classification()]))
        .check(|client| async move { client.confluence().list_classification_levels().await })
        .await;
    assert_eq!(levels[0].name.as_deref(), Some("Secret"));

    let on = ContentRef::page("123");
    Call::new("GET", "/wiki/api/v2/pages/123/classification-level")
        .query(&[("status", "draft")])
        .reply(classification())
        .check(|client| async move {
            client
                .confluence()
                .get_classification(on, Some("draft"))
                .await
        })
        .await;
    Call::new("GET", "/wiki/api/v2/databases/77/classification-level")
        .reply(classification())
        .check(|client| async move {
            client
                .confluence()
                .get_classification(ContentRef::database("77"), None)
                .await
        })
        .await;
    Call::new("PUT", "/wiki/api/v2/pages/123/classification-level")
        .body(json!({"id": "ari:1", "status": "current"}))
        .check(|client| async move {
            client
                .confluence()
                .set_classification(on, "ari:1", "current")
                .await
        })
        .await;
    Call::new("POST", "/wiki/api/v2/pages/123/classification-level/reset")
        .body(json!({"status": "current"}))
        .check(|client| async move {
            client
                .confluence()
                .reset_classification(on, "current")
                .await
        })
        .await;
}

#[tokio::test]
async fn a_space_has_a_default_classification() {
    const SPACE: &str = "/wiki/api/v2/spaces/98/classification-level/default";
    Call::new("GET", SPACE)
        .reply(classification())
        .check(|client| async move { client.confluence().get_space_classification("98").await })
        .await;
    Call::new("PUT", SPACE)
        .body(json!({"id": "ari:1"}))
        .check(|client| async move {
            client
                .confluence()
                .set_space_classification("98", "ari:1")
                .await
        })
        .await;
    Call::new("DELETE", SPACE)
        .check(|client| async move { client.confluence().remove_space_classification("98").await })
        .await;
}

#[tokio::test]
async fn spaces_are_listed_read_and_created() {
    let spaces = Call::new("GET", "/wiki/api/v2/spaces")
        .query(&[
            ("ids", "98"),
            ("keys", "DOCS,OPS"),
            ("type", "global"),
            ("status", "current"),
            ("labels", "a,b"),
            ("favorited-by", "5b10a"),
            ("not-favorited-by", "5b10b"),
            ("description-format", "plain"),
            ("include-icon", "true"),
            ("sort", "-name"),
        ])
        .reply(list_of(&space()))
        .check(|client| async move {
            let query = SpaceQuery::new()
                .with_ids(["98"])
                .with_keys(["DOCS", "OPS"])
                .with_space_type("global")
                .with_status("current")
                .with_labels(["a", "b"])
                .with_favorited_by("5b10a")
                .with_not_favorited_by("5b10b")
                .with_description_format("plain")
                .with_include_icon(true)
                .with_sort("-name");
            client.confluence().list_spaces(&query).await
        })
        .await;
    assert_eq!(spaces.results[0].key.as_deref(), Some("DOCS"));

    let read = Call::new("GET", "/wiki/api/v2/spaces/98")
        .query(&[
            ("include-permissions", "true"),
            ("include-role-assignments", "true"),
        ])
        .reply(space())
        .check(|client| async move {
            let options = SpaceOptions::new()
                .with_include_permissions(true)
                .with_include_role_assignments(true);
            client.confluence().get_space("98", &options).await
        })
        .await;
    let permission = &read.permissions.expect("permissions").results[0];
    let operation = permission.operation.as_ref().expect("an operation");
    assert_eq!(operation.key.as_deref(), Some("create"));

    Call::new("POST", "/wiki/api/v2/spaces")
        .body(json!({
            "name": "Docs", "key": "DOCS",
            "description": {"value": "All docs", "representation": "plain"},
            "roleAssignments": [
                {"principal": {"principalType": "USER", "principalId": "5b10a"}, "roleId": "r-1"}
            ],
            "createPrivateSpace": false
        }))
        .reply(space())
        .check(|client| async move {
            let admin =
                RoleAssignmentInput::new(Principal::new("USER", "5b10a")).with_role_id("r-1");
            let request = CreateSpace::new("Docs")
                .with_key("DOCS")
                .with_description(SpaceDescriptionInput::plain("All docs"))
                .with_role_assignments([admin])
                .with_create_private_space(false);
            client.confluence().create_space(&request).await
        })
        .await;
}

#[tokio::test]
async fn spaces_are_changed_and_deleted() {
    let changed = Call::new("PUT", "/wiki/rest/api/space/DOCS")
        .body(json!({
            "name": "Old docs", "status": "archived",
            "description": {"plain": {"value": "Read only", "representation": "plain"}}
        }))
        .reply(json!({
            "id": 98, "key": "DOCS", "name": "Old docs", "type": "global", "status": "archived",
            "description": {"plain": {"value": "Read only", "representation": "plain",
                                      "embeddedContent": []}, "_expandable": {}},
            "_links": {}
        }))
        .check(|client| async move {
            let change = UpdateSpace::new()
                .with_name("Old docs")
                .with_status("archived")
                .with_description("Read only");
            client.confluence().update_space("DOCS", &change).await
        })
        .await;
    assert_eq!(changed.id, "98");
    Call::new("PUT", "/wiki/rest/api/space/DOCS")
        .body(json!({"name": "Docs"}))
        // The first API writes these two as plain lists, where v2 nests them.
        .reply(
            json!({"id": 98, "key": "DOCS", "name": "Docs", "type": "global",
                      "operations": [{"operation": "read", "targetType": "space"}],
                      "permissions": [{"id": 1}]}),
        )
        .check(|client| async move {
            client
                .confluence()
                .update_space("DOCS", &UpdateSpace::new().with_name("Docs"))
                .await
        })
        .await;

    let task = Call::new("DELETE", "/wiki/rest/api/space/DOCS")
        .reply(long_task_ref())
        .check(|client| async move { client.confluence().delete_space("DOCS").await })
        .await;
    assert_eq!(task.id, "1180606");
}

#[tokio::test]
async fn space_permissions_and_properties_are_read_and_written() {
    const PATH: &str = "/wiki/api/v2/spaces/98/properties/44";

    Call::new("GET", "/wiki/api/v2/spaces/98/permissions")
        .query(&[("limit", "1")])
        .reply(list_of(&json!({
            "id": "3", "principal": {"type": "user", "id": "5b10a"},
            "operation": {"key": "use", "targetType": "space"}
        })))
        .check(|client| async move {
            client
                .confluence()
                .list_space_permissions("98", &ListQuery::new().with_limit(1))
                .await
        })
        .await;
    let available = Call::new("GET", "/wiki/api/v2/space-permissions")
        .reply(list_of(&json!({
            "id": "read/space", "displayName": "View", "description": "",
            "requiredPermissionIds": ["use"]
        })))
        .check(|client| async move {
            client
                .confluence()
                .list_available_space_permissions(&ListQuery::new())
                .await
        })
        .await;
    assert_eq!(available.results[0].required_permission_ids, ["use"]);

    let property = json!({
        "id": "44", "key": "k", "value": 1, "createdAt": "2026-12-01T09:00:00.000Z",
        "createdBy": "5b10a",
        "version": {"createdAt": "2026-12-01T09:00:00.000Z", "createdBy": "5b10a", "message": "", "number": 44}
    });
    let properties = Call::new("GET", "/wiki/api/v2/spaces/98/properties")
        .query(&[("key", "k")])
        .reply(list_of(&property))
        .check(|client| async move {
            client
                .confluence()
                .list_space_properties("98", &PropertyQuery::new().with_key("k"))
                .await
        })
        .await;
    let version = properties.results[0].version.as_ref().expect("a version");
    assert_eq!(version.number, Some(44));
    Call::new("POST", "/wiki/api/v2/spaces/98/properties")
        .body(json!({"key": "k", "value": 1}))
        .reply(property.clone())
        .check(|client| async move {
            client
                .confluence()
                .create_space_property("98", "k", &json!(1))
                .await
        })
        .await;
    Call::new("GET", PATH)
        .reply(property.clone())
        .check(|client| async move { client.confluence().get_space_property("98", "44").await })
        .await;
    Call::new("PUT", PATH)
        .body(json!({"key": "k", "value": 2, "version": {"number": 45}}))
        .reply(property)
        .check(|client| async move {
            client
                .confluence()
                .update_space_property("98", "44", "k", &json!(2), &VersionInput::new(45))
                .await
        })
        .await;
    Call::new("DELETE", PATH)
        .check(|client| async move { client.confluence().delete_space_property("98", "44").await })
        .await;
}

#[tokio::test]
async fn space_roles_are_managed_and_assigned() {
    const PATH: &str = "/wiki/api/v2/spaces/98/role-assignments";

    let role = json!({
        "id": "r-1", "type": "CUSTOM", "name": "Writer", "description": "Writes",
        "spacePermissions": ["create/page"]
    });
    let mode = Call::new("GET", "/wiki/api/v2/space-role-mode")
        .reply(json!({"mode": "ROLES"}))
        .check(|client| async move { client.confluence().get_space_role_mode().await })
        .await;
    assert_eq!(mode.mode, "ROLES");
    let roles = Call::new("GET", "/wiki/api/v2/space-roles")
        .query(&[
            ("space-id", "98"),
            ("role-type", "CUSTOM"),
            ("principal-type", "USER"),
        ])
        .reply(list_of(&role))
        .check(|client| async move {
            let query = SpaceRoleQuery::new()
                .with_space_id("98")
                .with_role_type("CUSTOM")
                .with_principal_type("USER");
            client.confluence().list_space_roles(&query).await
        })
        .await;
    assert_eq!(roles.results[0].space_permissions, ["create/page"]);
    Call::new("GET", "/wiki/api/v2/space-roles/r-1")
        .reply(role.clone())
        .check(|client| async move { client.confluence().get_space_role("r-1").await })
        .await;
    Call::new("POST", "/wiki/api/v2/space-roles")
        .body(
            json!({"name": "Writer", "description": "Writes", "spacePermissions": ["create/page"]}),
        )
        .reply(role)
        .check(|client| async move {
            let request = SpaceRoleInput::new("Writer", "Writes", ["create/page"]);
            client.confluence().create_space_role(&request).await
        })
        .await;
    let task = Call::new("PUT", "/wiki/api/v2/space-roles/r-1")
        .body(json!({
            "name": "Writer", "description": "Writes", "spacePermissions": [],
            "guestReassignmentRoleId": "r-2"
        }))
        .reply(json!({"id": "r-1", "type": "CUSTOM", "name": "Writer", "description": "Writes", "taskId": "t-1"}))
        .check(|client| async move {
            let request = SpaceRoleInput::new("Writer", "Writes", Vec::<String>::new())
                .with_guest_reassignment_role_id("r-2");
            client.confluence().update_space_role("r-1", &request).await
        })
        .await;
    assert_eq!(task.task_id.as_deref(), Some("t-1"));
    Call::new("DELETE", "/wiki/api/v2/space-roles/r-1")
        .reply(json!({"taskId": "t-2"}))
        .check(|client| async move { client.confluence().delete_space_role("r-1").await })
        .await;

    let assigned = list_of(&json!({
        "principal": {"principalType": "USER", "principalId": "5b10a"}, "roleId": "r-1"
    }));
    let assignments = Call::new("GET", PATH)
        .query(&[("role-id", "r-1"), ("principal-id", "5b10a")])
        .reply(assigned.clone())
        .check(|client| async move {
            let query = RoleAssignmentQuery::new()
                .with_role_id("r-1")
                .with_principal_id("5b10a");
            client
                .confluence()
                .list_role_assignments("98", &query)
                .await
        })
        .await;
    assert_eq!(assignments.results[0].role_id.as_deref(), Some("r-1"));
    Call::new("POST", PATH)
        .body(json!([
            {"principal": {"principalType": "USER", "principalId": "5b10a"}, "roleId": "r-1"},
            {"principal": {"principalType": "GROUP", "principalId": "g-1"}}
        ]))
        .reply(assigned)
        .check(|client| async move {
            let changes = [
                RoleAssignmentInput::new(Principal::new("USER", "5b10a")).with_role_id("r-1"),
                RoleAssignmentInput::new(Principal::new("GROUP", "g-1")),
            ];
            client
                .confluence()
                .set_role_assignments("98", &changes)
                .await
        })
        .await;
}

fn user() -> Value {
    json!({
        "type": "known", "username": "", "userKey": "", "accountId": "5b10a",
        "accountType": "atlassian", "email": "", "publicName": "Lee", "displayName": "Lee",
        "timeZone": null, "isExternalCollaborator": false, "isGuest": false,
        "profilePicture": {"path": "/wiki/aa-avatar/1", "width": 48, "height": 48, "isDefault": true}
    })
}

#[tokio::test]
async fn content_and_users_are_searched() {
    let found = Call::new("GET", "/wiki/rest/api/search")
        .query(&[
            ("cql", "type = page"),
            ("cqlcontext", "{\"spaceKey\":\"DOCS\"}"),
            ("includeArchivedSpaces", "true"),
            ("excludeCurrentSpaces", "false"),
            ("excerpt", "none"),
            ("expand", "content.space,content.version"),
            ("cursor", "c"),
            ("limit", "25"),
        ])
        .reply(json!({
            "results": [{
                "content": {"id": "123", "type": "page", "status": "current", "title": "Release notes",
                            "_links": {"webui": "/spaces/DOCS/pages/123"}},
                "title": "@@@hl@@@Release@@@endhl@@@ notes", "excerpt": "Nothing broke",
                "url": "/spaces/DOCS/pages/123", "breadcrumbs": [], "entityType": "content",
                "iconCssClass": "", "lastModified": "2026-12-01T09:00:00.000Z",
                "friendlyLastModified": "yesterday", "score": 0.5
            }],
            "start": 0, "limit": 25, "size": 1, "totalSize": 40, "cqlQuery": "type = page",
            "searchDuration": 12,
            "_links": {"base": "https://your-domain.atlassian.net/wiki", "context": "/wiki",
                       "next": "/rest/api/search?cql=type=page&limit=25&cursor=raNDoMsTRiNg"}
        }))
        .check(|client| async move {
            let query = ContentSearchQuery::new()
                .with_cql_context("{\"spaceKey\":\"DOCS\"}")
                .with_include_archived_spaces(true)
                .with_exclude_current_spaces(false)
                .with_excerpt("none")
                .with_expand(["content.space", "content.version"])
                .with_cursor("c")
                .with_limit(25);
            client.confluence().search("type = page", &query).await
        })
        .await;
    assert_eq!(found.next_cursor().as_deref(), Some("raNDoMsTRiNg"));
    assert_eq!(found.total_size, Some(40));
    let content = found.results[0].content.as_ref().expect("content");
    assert_eq!(content.id, "123");

    let users = Call::new("GET", "/wiki/rest/api/search/user")
        .query(&[
            ("cql", "user.fullname ~ \"Lee\""),
            ("start", "2"),
            ("limit", "1"),
        ])
        .reply(json!({
            "results": [{"user": user(), "title": "Lee", "excerpt": "", "url": "/people/5b10a",
                         "entityType": "user", "score": 0.0}],
            "start": 2, "limit": 1, "size": 1, "totalSize": 4, "_links": {}
        }))
        .check(|client| async move {
            let query = UserSearchQuery::new().with_start(2).with_limit(1);
            client
                .confluence()
                .search_users("user.fullname ~ \"Lee\"", &query)
                .await
        })
        .await;
    assert_eq!(users.next_start(), Some(3));
    let user = users.results[0].user.as_ref().expect("a user");
    assert_eq!(user.display_name.as_deref(), Some("Lee"));
}

#[tokio::test]
async fn users_are_read_and_invited() {
    let me = Call::new("GET", "/wiki/rest/api/user/current")
        .query(&[("expand", "operations,personalSpace")])
        .reply(user())
        .check(|client| async move {
            client
                .confluence()
                .get_current_user(&["operations", "personalSpace"])
                .await
        })
        .await;
    assert_eq!(me.account_id.as_deref(), Some("5b10a"));
    Call::new("GET", "/wiki/rest/api/user")
        .query(&[("accountId", "5b10a")])
        .reply(user())
        .check(|client| async move { client.confluence().get_user("5b10a", &[]).await })
        .await;
    let users = Call::new("POST", "/wiki/api/v2/users-bulk")
        .body(json!({"accountIds": ["5b10a"]}))
        .reply(list_of(&json!({
            "displayName": "Lee", "timeZone": "Europe/Berlin", "personalSpaceId": "9",
            "isExternalCollaborator": true, "accountStatus": "active", "accountId": "5b10a",
            "email": "", "accountType": "atlassian", "publicName": "Lee",
            "profilePicture": {"path": "/p", "isDefault": true}
        })))
        .check(|client| async move { client.confluence().lookup_users(&["5b10a"]).await })
        .await;
    assert_eq!(users.results[0].personal_space_id.as_deref(), Some("9"));
    let access = Call::new("POST", "/wiki/api/v2/user/access/check-access-by-email")
        .body(json!({"emails": ["lee@example.test", "nobody"]}))
        .reply(json!({"emailsWithoutAccess": ["lee@example.test"], "invalidEmails": ["nobody"]}))
        .check(|client| async move {
            client
                .confluence()
                .check_access_by_email(&["lee@example.test", "nobody"])
                .await
        })
        .await;
    assert_eq!(access.emails_without_access, ["lee@example.test"]);
    Call::new("POST", "/wiki/api/v2/user/access/invite-by-email")
        .body(json!({"emails": ["lee@example.test"]}))
        .check(|client| async move {
            client
                .confluence()
                .invite_by_email(&["lee@example.test"])
                .await
        })
        .await;
}

#[tokio::test]
async fn tasks_are_listed_read_and_ticked() {
    let task = json!({
        "id": "5", "localId": "1", "spaceId": "98", "pageId": "123", "blogPostId": null,
        "status": "incomplete", "body": {"storage": {"representation": "storage", "value": "Ship it"}},
        "createdBy": "5b10a", "assignedTo": "5b10b", "completedBy": null,
        "createdAt": "2026-12-01T09:00:00.000Z", "updatedAt": "2026-12-01T09:00:00.000Z",
        "dueAt": "2026-12-31T00:00:00.000Z", "completedAt": null
    });
    let tasks = Call::new("GET", "/wiki/api/v2/tasks")
        .query(&[
            ("body-format", "storage"),
            ("include-blank-tasks", "false"),
            ("status", "incomplete"),
            ("task-id", "5"),
            ("space-id", "98"),
            ("page-id", "123"),
            ("page-id", "124"),
            ("blogpost-id", "321"),
            ("created-by", "5b10a"),
            ("assigned-to", "5b10b"),
            ("completed-by", "5b10c"),
            ("created-at-from", "1"),
            ("created-at-to", "2"),
            ("due-at-from", "3"),
            ("due-at-to", "4"),
            ("completed-at-from", "5"),
            ("completed-at-to", "6"),
        ])
        .reply(list_of(&task))
        .check(|client| async move {
            let query = TaskQuery::new()
                .with_body_format("storage")
                .with_include_blank_tasks(false)
                .with_status("incomplete")
                .with_task_id(["5"])
                .with_space_id(["98"])
                .with_page_id(["123", "124"])
                .with_blogpost_id(["321"])
                .with_created_by(["5b10a"])
                .with_assigned_to(["5b10b"])
                .with_completed_by(["5b10c"])
                .with_created_at_from(1)
                .with_created_at_to(2)
                .with_due_at_from(3)
                .with_due_at_to(4)
                .with_completed_at_from(5)
                .with_completed_at_to(6);
            client.confluence().list_tasks(&query).await
        })
        .await;
    assert_eq!(tasks.results[0].assigned_to.as_deref(), Some("5b10b"));
    Call::new("GET", "/wiki/api/v2/tasks/5")
        .query(&[("body-format", "atlas_doc_format")])
        .reply(task.clone())
        .check(|client| async move {
            client
                .confluence()
                .get_task("5", Some("atlas_doc_format"))
                .await
        })
        .await;
    Call::new("PUT", "/wiki/api/v2/tasks/5")
        .body(json!({"status": "complete"}))
        .reply(task)
        .check(|client| async move { client.confluence().set_task_status("5", "complete").await })
        .await;
}

#[tokio::test]
async fn ids_are_turned_into_kinds() {
    let kinds = Call::new("POST", "/wiki/api/v2/content/convert-ids-to-types")
        .body(json!({"contentIds": ["123", "900", "1"]}))
        .reply(json!({"results": {"123": "page", "900": "inline-comment", "1": null}}))
        .check(|client| async move {
            client
                .confluence()
                .get_content_types(&["123", "900", "1"])
                .await
        })
        .await;
    assert_eq!(kinds["900"].as_deref(), Some("inline-comment"));
    assert_eq!(kinds["1"], None);
}

#[tokio::test]
async fn pages_are_copied_and_archived() {
    for (destination, wire) in [
        (
            CopyDestination::Space("DOCS".into()),
            json!({"type": "space", "value": "DOCS"}),
        ),
        (
            CopyDestination::ParentPage("1".into()),
            json!({"type": "parent_page", "value": "1"}),
        ),
        (
            CopyDestination::ParentContent("1".into()),
            json!({"type": "parent_content", "value": "1"}),
        ),
        (
            CopyDestination::ExistingPage("1".into()),
            json!({"type": "existing_page", "value": "1"}),
        ),
    ] {
        let copy = Call::new("POST", "/wiki/rest/api/content/123/copy")
            .body(json!({"copyAttachments": true, "pageTitle": "Copy", "destination": wire}))
            .reply(json!({
                "id": "124", "type": "page", "status": "current", "title": "Copy",
                "space": {"id": 98, "key": "DOCS"}, "version": {"number": 1}, "_links": {}
            }))
            .check(|client| async move {
                let request = CopyPage::new(destination)
                    .with_copy_attachments(true)
                    .with_page_title("Copy");
                client.confluence().copy_page("123", &request).await
            })
            .await;
        assert_eq!(copy.id, "124");
    }
    let task = Call::new("POST", "/wiki/rest/api/content/123/pagehierarchy/copy")
        .body(json!({
            "destinationPageId": "1", "copyDescendants": true, "copyLabels": true,
            "titleOptions": {"prefix": "2027 ", "search": "old", "replace": "new"}
        }))
        .reply(long_task_ref())
        .check(|client| async move {
            let titles = TitleOptions::new()
                .with_prefix("2027 ")
                .with_search("old")
                .with_replace("new");
            let request = CopyPageTree::new("1")
                .with_copy_descendants(true)
                .with_copy_labels(true)
                .with_title_options(titles);
            client.confluence().copy_page_tree("123", &request).await
        })
        .await;
    let links = task.links.expect("links");
    assert_eq!(links.status.as_deref(), Some("/rest/api/longtask/1180606"));

    Call::new("POST", "/wiki/rest/api/content/archive")
        .body(json!({"pages": [{"id": 123}, {"id": 124}], "suppressNotifications": true}))
        .reply(long_task_ref())
        .check(|client| async move {
            client
                .confluence()
                .archive_pages(&["123", "124"], true)
                .await
        })
        .await;
}

#[tokio::test]
async fn long_tasks_are_followed() {
    let task = json!({
        "ari": "ari:1", "id": "1180606", "name": {"key": "copy", "args": []}, "elapsedTime": 1200,
        "percentageComplete": 100, "successful": false, "finished": true,
        "messages": [{"translation": "Copied 3 pages", "args": [3]}], "status": "Failed",
        "errors": [{"key": "ERROR_COPY_PAGE", "translation": "One page failed", "args": []}],
        "additionalDetails": {"destinationId": "124"}
    });
    let tasks = Call::new("GET", "/wiki/rest/api/longtask")
        .query(&[("key", "copy"), ("start", "0"), ("limit", "100")])
        .reply(
            json!({"results": [task.clone()], "start": 0, "limit": 100, "size": 1, "_links": {}}),
        )
        .check(|client| async move {
            let query = LongTaskQuery::new()
                .with_key("copy")
                .with_start(0)
                .with_limit(100);
            client.confluence().list_long_tasks(&query).await
        })
        .await;
    assert_eq!(tasks.next_cursor(), None);
    let read = Call::new("GET", "/wiki/rest/api/longtask/1180606")
        .reply(task)
        .check(|client| async move { client.confluence().get_long_task("1180606").await })
        .await;
    assert_eq!((read.finished, read.successful), (Some(true), Some(false)));
    assert_eq!(
        read.errors[0].translation.as_deref(),
        Some("One page failed")
    );
}

#[tokio::test]
async fn states_are_read_set_and_removed() {
    const PATH: &str = "/wiki/rest/api/content/123/state";
    let state = json!({
        "contentState": {"id": 73, "name": "In progress", "color": "#ff7452"},
        "lastUpdated": "2026-12-01T09:00:00.000Z"
    });
    let read = Call::new("GET", PATH)
        .query(&[("status", "current")])
        .reply(state.clone())
        .check(|client| async move {
            client
                .confluence()
                .get_content_state("123", "current")
                .await
        })
        .await;
    let shown = read.content_state.expect("a state");
    assert_eq!(shown.id.as_deref(), Some("73"));
    for (input, wire) in [
        (ContentStateInput::Existing { id: 73 }, json!({"id": 73})),
        (
            ContentStateInput::Custom {
                name: "Mine".into(),
                color: "#ff7452".into(),
            },
            json!({"name": "Mine", "color": "#ff7452"}),
        ),
    ] {
        Call::new("PUT", PATH)
            .query(&[("status", "draft")])
            .body(wire)
            .reply(state.clone())
            .check(|client| async move {
                client
                    .confluence()
                    .set_content_state("123", "draft", &input)
                    .await
            })
            .await;
    }
    let removed = Call::new("DELETE", PATH)
        .query(&[("status", "current")])
        .reply(json!({"contentState": null, "lastUpdated": "2026-12-01T09:00:00.000Z"}))
        .check(|client| async move {
            client
                .confluence()
                .remove_content_state("123", "current")
                .await
        })
        .await;
    assert_eq!(removed.content_state, None);
    let available = Call::new("GET", "/wiki/rest/api/content/123/state/available")
        .reply(json!({
            "spaceContentStates": [{"id": 0, "name": "Rough draft", "color": "#ffc400"}],
            "customContentStates": []
        }))
        .check(|client| async move {
            client
                .confluence()
                .list_available_content_states("123")
                .await
        })
        .await;
    assert_eq!(available.space_content_states[0].id.as_deref(), Some("0"));
}

#[tokio::test]
async fn content_spaces_and_labels_are_watched() {
    for (target, path) in [
        (
            WatchTarget::Content("123"),
            "/wiki/rest/api/user/watch/content/123",
        ),
        (
            WatchTarget::Space("DOCS"),
            "/wiki/rest/api/user/watch/space/DOCS",
        ),
        (
            WatchTarget::Label("release"),
            "/wiki/rest/api/user/watch/label/release",
        ),
    ] {
        let watching = Call::new("GET", path)
            .reply(json!({"watching": true}))
            .check(|client| async move { client.confluence().is_watching(target, None).await })
            .await;
        assert!(watching);
        let ((), request) = Call::new("POST", path)
            .query(&[("accountId", "5b10b")])
            .exchange(
                |client| async move { client.confluence().watch(target, Some("5b10b")).await },
            )
            .await;
        assert_eq!(request.headers["x-atlassian-token"], "no-check");
        let ((), request) = Call::new("DELETE", path)
            .exchange(|client| async move { client.confluence().unwatch(target, None).await })
            .await;
        assert_eq!(request.headers["x-atlassian-token"], "no-check");
    }
}

#[tokio::test]
async fn content_is_converted() {
    let id = Call::new("POST", "/wiki/rest/api/contentbody/convert/async/view")
        .query(&[
            ("spaceKeyContext", "DOCS"),
            ("contentIdContext", "123"),
            ("allowCache", "true"),
            ("embeddedContentRender", "current"),
            ("expand", "webresource"),
        ])
        .body(body_json())
        .reply(json!({"asyncId": "a-1"}))
        .check(|client| async move {
            let options = ConversionOptions::new()
                .with_space_key_context("DOCS")
                .with_content_id_context("123")
                .with_allow_cache(true)
                .with_embedded_content_render("current")
                .with_expand(["webresource"]);
            client
                .confluence()
                .start_conversion(&body(), "view", &options)
                .await
        })
        .await;
    assert_eq!(id, "a-1");
    let result = Call::new("GET", "/wiki/rest/api/contentbody/convert/async/a-1")
        .reply(json!({
            "value": "<p>Hi</p>", "representation": "view", "renderTaskId": "a-1", "error": "",
            "status": "COMPLETED", "embeddedContent": [], "_links": {}
        }))
        .check(|client| async move { client.confluence().get_conversion("a-1").await })
        .await;
    assert_eq!(result.status.as_deref(), Some("COMPLETED"));
}

/// Runs `call` and checks that it was refused without a request.
async fn refused<T, F>(what: &str, call: F)
where
    F: AsyncFnOnce(Confluence<'_>) -> threatflux_atlassian_sdk::Result<T>,
{
    let mock = JiraMock::start().await;
    let client = common::client_for(&mock);
    let result = call(client.confluence()).await;
    assert!(
        matches!(result, Err(AtlassianError::Validation { .. })),
        "{what} is refused"
    );
    assert!(mock.journal().await.is_empty(), "{what} sends nothing");
}

#[tokio::test]
async fn a_kind_without_such_a_route_is_refused() {
    let folder = ContentRef::folder("1");
    let page = ContentRef::page("1");
    refused("labels of a folder", async |c| {
        c.list_labels(folder, &LabelQuery::new()).await
    })
    .await;
    refused("attachments of a folder", async |c| {
        c.list_attachments(folder, &AttachmentQuery::new()).await
    })
    .await;
    refused("versions of a folder", async |c| {
        c.list_versions(folder, &VersionQuery::new()).await
    })
    .await;
    refused("a version of a folder", async |c| {
        c.get_version(folder, 1).await
    })
    .await;
    refused("likes of a folder", async |c| c.count_likes(folder).await).await;
    refused("who likes a folder", async |c| {
        c.list_likes(folder, &ListQuery::new()).await
    })
    .await;
    refused("classification of a folder", async |c| {
        c.get_classification(folder, None).await
    })
    .await;
    refused("permissions of an attachment", async |c| {
        c.get_restriction_state(ContentRef::attachment("1")).await
    })
    .await;
    refused("a page as a tree item", async |c| {
        c.delete_tree_item(page).await
    })
    .await;
    refused("children of a blog post", async |c| {
        c.list_children(ContentRef::blog_post("1"), &ListQuery::new())
            .await
    })
    .await;
    refused("a page as a comment", async |c| {
        c.delete_comment(page).await
    })
    .await;
    refused("custom content in a folder", async |c| {
        c.list_custom_content_in(folder, "note", &CustomContentQuery::new())
            .await
    })
    .await;
    refused("a footer comment on a folder", async |c| {
        c.create_footer_comment(folder, &body()).await
    })
    .await;
    refused("a footer answer to an inline comment", async |c| {
        c.create_footer_comment(ContentRef::inline_comment("1"), &body())
            .await
    })
    .await;
    refused("an inline comment on an attachment", async |c| {
        c.create_inline_comment(ContentRef::attachment("1"), &body(), None)
            .await
    })
    .await;
    assert_eq!(folder.kind(), ContentKind::Folder);
    assert_eq!(folder.id(), "1");
}

#[tokio::test]
async fn a_request_confluence_would_refuse_is_not_sent() {
    let selection = TextSelection::new("broke", 1, 0);
    refused("an inline comment without its text", async |c| {
        c.create_inline_comment(ContentRef::page("1"), &body(), None)
            .await
    })
    .await;
    refused("an answer with a text", async |c| {
        c.create_inline_comment(ContentRef::inline_comment("1"), &body(), Some(&selection))
            .await
    })
    .await;
    refused("a space without key and alias", async |c| {
        c.create_space(&CreateSpace::new("Docs")).await
    })
    .await;
    refused("no labels", async |c| c.add_labels("1", &[]).await).await;
    refused("no pages to archive", async |c| {
        c.archive_pages(&[], false).await
    })
    .await;
    refused("a page id that is no number", async |c| {
        c.archive_pages(&["abc"], false).await
    })
    .await;
    let many = vec!["1"; MAX_PAGES_PER_ARCHIVE + 1];
    refused("too many pages", async |c| {
        c.archive_pages(&many, false).await
    })
    .await;
    refused("too many accounts", async |c| {
        c.lookup_users(&many[..=MAX_USERS_PER_LOOKUP]).await
    })
    .await;
    refused("too many ids", async |c| {
        c.get_content_types(&many[..=MAX_CONTENT_TYPES]).await
    })
    .await;
    refused("no page id", async |c| c.delete_page("").await).await;
}

/// CONFCLOUD-81834: a list can hand out the cursor it was just asked with.
#[tokio::test]
async fn a_list_that_hands_the_same_cursor_out_again_is_an_error() {
    let mock = JiraMock::start().await;
    let page = json!({
        "results": [{"id": "1", "title": "Again"}],
        "_links": {"next": "/wiki/api/v2/pages?limit=1&cursor=SAME"}
    });
    mock.stub("GET", "/wiki/api/v2/pages", Step::json(200, &page))
        .await;
    let client = common::client_for(&mock);

    let mut query = PageQuery::new().with_limit(1);
    let first = client
        .confluence()
        .list_pages(&query)
        .await
        .expect("a page");
    let cursor = first.next_cursor().expect("a cursor");
    query = query.with_cursor(cursor);

    let error = client.confluence().list_pages(&query).await;
    let error = error.expect_err("the list is stuck");
    assert!(error.to_string().contains("did not advance"), "{error}");
}

#[tokio::test]
async fn a_role_assignment_without_a_complete_principal_is_still_read() {
    let page = Call::new("GET", "/wiki/api/v2/spaces/98/role-assignments")
        .reply(json!({"results": [
            {"principal": null, "roleId": "1"},
            {"principal": {"principalType": "ACCESS_CLASS"}, "roleId": "2"}
        ]}))
        .check(|client| async move {
            client
                .confluence()
                .list_role_assignments("98", &RoleAssignmentQuery::new())
                .await
        })
        .await;
    assert_eq!(page.results[0].principal, None);
    assert_eq!(page.results[1].role_id.as_deref(), Some("2"));
}
