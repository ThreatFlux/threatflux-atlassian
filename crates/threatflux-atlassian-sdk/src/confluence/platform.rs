//! Search, tasks, users, copies and the other calls that go across content.

use std::collections::BTreeMap;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{json, Value};

use super::model::{
    AccessCheck, AvailableContentStates, ConfluenceUser, ContentStateReport, Conversion,
    CursorPage, LegacyContent, LongTask, LongTaskRef, ResultPage, SearchResult, Task,
};
use super::query::{
    ContentSearchQuery, ConversionOptions, LongTaskQuery, TaskQuery, UserSearchQuery,
};
use super::request::{BodyInput, ContentStateInput, CopyPage, CopyPageTree, WatchTarget};
use super::Confluence;
use crate::client::{Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};

/// The most content ids [`Confluence::get_content_types`] looks up in one call.
pub const MAX_CONTENT_TYPES: usize = 100;

/// The most accounts [`Confluence::lookup_users`] looks up in one call.
pub const MAX_USERS_PER_LOOKUP: usize = 250;

/// The most pages [`Confluence::archive_pages`] archives in one call.
pub const MAX_PAGES_PER_ARCHIVE: usize = 300;

/// The reply that maps content ids to types.
#[derive(Deserialize)]
struct ContentTypes {
    results: BTreeMap<String, Option<String>>,
}

/// The reply that says whether someone watches something.
#[derive(Deserialize)]
struct Watching {
    watching: bool,
}

/// The reply that names a conversion.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConversionStarted {
    async_id: String,
}

/// Refuses a list of ids that Confluence would not take.
fn check_batch(len: usize, most: usize, what: &str) -> Result<()> {
    if len == 0 || len > most {
        return Err(AtlassianError::validation(format!(
            "Confluence takes between 1 and {most} {what} per call, not {len}"
        )));
    }
    Ok(())
}

/// The body that names the pages to archive. Their ids are numbers here.
fn archive_body(page_ids: &[&str], suppress_notifications: bool) -> Result<Value> {
    check_batch(page_ids.len(), MAX_PAGES_PER_ARCHIVE, "pages")?;
    let pages = page_ids
        .iter()
        .map(|id| {
            id.parse::<u64>()
                .map(|id| json!({ "id": id }))
                .map_err(|_| AtlassianError::validation(format!("{id:?} is not a page id")))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({ "pages": pages, "suppressNotifications": suppress_notifications }))
}

/// The header that Confluence wants on a watch.
fn no_xsrf_check() -> HeaderMap {
    HeaderMap::from_iter([(
        HeaderName::from_static("x-atlassian-token"),
        HeaderValue::from_static("no-check"),
    )])
}

/// The query that names an account, or none for the caller.
fn account(account_id: Option<&str>) -> Vec<(&'static str, &str)> {
    account_id.map(|id| ("accountId", id)).into_iter().collect()
}

/// The query that expands `names`, or none.
fn expansion(names: &[&str]) -> Vec<(&'static str, String)> {
    if names.is_empty() {
        Vec::new()
    } else {
        vec![("expand", names.join(","))]
    }
}

impl Confluence<'_> {
    /// Searches content and spaces with CQL. `GET /wiki/rest/api/search`.
    ///
    /// Read the next page with [`ResultPage::next_cursor`]. Fields about users no
    /// longer work here; use [`search_users`](Self::search_users).
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn search(
        &self,
        cql: &str,
        options: &ContentSearchQuery,
    ) -> Result<ResultPage<SearchResult>> {
        let query = [vec![("cql", cql.to_string())], options.pairs()].concat();
        let segments = ["wiki", "rest", "api", "search"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Searches users with CQL, such as `user.fullname ~ "Lee"`. `GET
    /// /wiki/rest/api/search/user`.
    ///
    /// Read the next page with [`ResultPage::next_start`]. Only the fields `user`,
    /// `user.fullname` and `user.accountid` work here.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn search_users(
        &self,
        cql: &str,
        options: &UserSearchQuery,
    ) -> Result<ResultPage<SearchResult>> {
        let query = [vec![("cql", cql.to_string())], options.pairs()].concat();
        let segments = ["wiki", "rest", "api", "search", "user"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads who the caller is. `GET /wiki/rest/api/user/current`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_current_user(&self, expand: &[&str]) -> Result<ConfluenceUser> {
        let query = expansion(expand);
        let segments = ["wiki", "rest", "api", "user", "current"];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Reads a user. `GET /wiki/rest/api/user`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_user(&self, account_id: &str, expand: &[&str]) -> Result<ConfluenceUser> {
        let query = [
            vec![("accountId", account_id.to_string())],
            expansion(expand),
        ]
        .concat();
        let segments = ["wiki", "rest", "api", "user"];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Reads up to [`MAX_USERS_PER_LOOKUP`] users. `POST /wiki/api/v2/users-bulk`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of accounts is out of range, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn lookup_users(&self, account_ids: &[&str]) -> Result<CursorPage<ConfluenceUser>> {
        check_batch(account_ids.len(), MAX_USERS_PER_LOOKUP, "accounts")?;
        let body = json!({ "accountIds": account_ids });
        let segments = ["wiki", "api", "v2", "users-bulk"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::POST, &segments, Idempotency::ReadOnly).json(&body),
            )
            .await
    }

    /// Says which email addresses have no access to the site. `POST
    /// /wiki/api/v2/user/access/check-access-by-email`.
    ///
    /// Atlassian marks this route experimental, so it can change without notice.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn check_access_by_email(&self, emails: &[&str]) -> Result<AccessCheck> {
        let body = json!({ "emails": emails });
        let segments = [
            "wiki",
            "api",
            "v2",
            "user",
            "access",
            "check-access-by-email",
        ];
        self.transport
            .fetch(
                TransportRequest::new(Method::POST, &segments, Idempotency::ReadOnly).json(&body),
            )
            .await
    }

    /// Invites people to the site by email address. `POST
    /// /wiki/api/v2/user/access/invite-by-email`.
    ///
    /// Atlassian marks this route experimental, so it can change without notice. The
    /// invitations go out after the reply, and addresses that already have access are
    /// left alone.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn invite_by_email(&self, emails: &[&str]) -> Result<()> {
        let body = json!({ "emails": emails });
        let segments = ["wiki", "api", "v2", "user", "access", "invite-by-email"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Lists the checkbox items of pages and blog posts. `GET /wiki/api/v2/tasks`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_tasks(&self, options: &TaskQuery) -> Result<CursorPage<Task>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "tasks"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a checkbox item. `GET /wiki/api/v2/tasks/{task_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_task(&self, task_id: &str, body_format: Option<&str>) -> Result<Task> {
        let query = body_format
            .map(|format| ("body-format", format))
            .into_iter()
            .collect::<Vec<_>>();
        let segments = ["wiki", "api", "v2", "tasks", task_id];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Ticks a checkbox item, or takes the tick away. The statuses are `complete` and
    /// `incomplete`. `PUT /wiki/api/v2/tasks/{task_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn set_task_status(&self, task_id: &str, status: &str) -> Result<Task> {
        let body = json!({ "status": status });
        let segments = ["wiki", "api", "v2", "tasks", task_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Looks up what kind of content up to [`MAX_CONTENT_TYPES`] ids are. `POST
    /// /wiki/api/v2/content/convert-ids-to-types`.
    ///
    /// The type is `None` for an id that does not exist or that the caller cannot see.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of ids is out of range, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn get_content_types(
        &self,
        content_ids: &[&str],
    ) -> Result<BTreeMap<String, Option<String>>> {
        check_batch(content_ids.len(), MAX_CONTENT_TYPES, "content ids")?;
        let body = json!({ "contentIds": content_ids });
        let segments = ["wiki", "api", "v2", "content", "convert-ids-to-types"];
        let types: ContentTypes = self
            .transport
            .fetch(
                TransportRequest::new(Method::POST, &segments, Idempotency::ReadOnly).json(&body),
            )
            .await?;
        Ok(types.results)
    }

    /// Copies one page, without what is below it. `POST
    /// /wiki/rest/api/content/{page_id}/copy`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn copy_page(&self, page_id: &str, copy: &CopyPage) -> Result<LegacyContent> {
        let body = serde_json::to_value(copy)?;
        let segments = ["wiki", "rest", "api", "content", page_id, "copy"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Copies a page with what is below it. `POST
    /// /wiki/rest/api/content/{page_id}/pagehierarchy/copy`.
    ///
    /// The copying goes on after the reply. Read how far it is with
    /// [`get_long_task`](Self::get_long_task).
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn copy_page_tree(&self, page_id: &str, copy: &CopyPageTree) -> Result<LongTaskRef> {
        let body = serde_json::to_value(copy)?;
        let segments = [
            "wiki",
            "rest",
            "api",
            "content",
            page_id,
            "pagehierarchy",
            "copy",
        ];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Archives up to [`MAX_PAGES_PER_ARCHIVE`] pages. `POST
    /// /wiki/rest/api/content/archive`.
    ///
    /// The archiving goes on after the reply. Read how far it is with
    /// [`get_long_task`](Self::get_long_task).
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of pages is out of range or an id
    /// is not a number, before anything is sent. Otherwise whatever the transport
    /// returns.
    pub async fn archive_pages(
        &self,
        page_ids: &[&str],
        suppress_notifications: bool,
    ) -> Result<LongTaskRef> {
        let body = archive_body(page_ids, suppress_notifications)?;
        let segments = ["wiki", "rest", "api", "content", "archive"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Lists the tasks Confluence runs for the caller. `GET /wiki/rest/api/longtask`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_long_tasks(&self, options: &LongTaskQuery) -> Result<ResultPage<LongTask>> {
        let query = options.pairs();
        let segments = ["wiki", "rest", "api", "longtask"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads how far a task is. `GET /wiki/rest/api/longtask/{task_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_long_task(&self, task_id: &str) -> Result<LongTask> {
        let segments = ["wiki", "rest", "api", "longtask", task_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads the state an item shows beside its title. `GET
    /// /wiki/rest/api/content/{content_id}/state`.
    ///
    /// `status` is `current`, `draft` or `archived`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_content_state(
        &self,
        content_id: &str,
        status: &str,
    ) -> Result<ContentStateReport> {
        let query = [("status", status)];
        let segments = ["wiki", "rest", "api", "content", content_id, "state"];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Lists the states the caller can give an item. `GET
    /// /wiki/rest/api/content/{content_id}/state/available`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_available_content_states(
        &self,
        content_id: &str,
    ) -> Result<AvailableContentStates> {
        let segments = [
            "wiki",
            "rest",
            "api",
            "content",
            content_id,
            "state",
            "available",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Gives an item a state. This makes a new version of it. `PUT
    /// /wiki/rest/api/content/{content_id}/state`.
    ///
    /// `status` is `current` for what is published and `draft` for the draft.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn set_content_state(
        &self,
        content_id: &str,
        status: &str,
        state: &ContentStateInput,
    ) -> Result<ContentStateReport> {
        let query = [("status", status)];
        let body = serde_json::to_value(state)?;
        let segments = ["wiki", "rest", "api", "content", content_id, "state"];
        self.transport
            .store(
                TransportRequest::new(Method::PUT, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Takes the state off an item. This makes a new version of it. `DELETE
    /// /wiki/rest/api/content/{content_id}/state`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn remove_content_state(
        &self,
        content_id: &str,
        status: &str,
    ) -> Result<ContentStateReport> {
        let query = [("status", status)];
        let segments = ["wiki", "rest", "api", "content", content_id, "state"];
        self.transport
            .store(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads whether someone watches an item. `GET
    /// /wiki/rest/api/user/watch/{kind}/{id}`.
    ///
    /// Without an account id this is about the caller. Asking about anybody else takes
    /// an administrator.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn is_watching(
        &self,
        target: WatchTarget<'_>,
        account_id: Option<&str>,
    ) -> Result<bool> {
        let query = account(account_id);
        let (kind, id) = target.segments();
        let segments = ["wiki", "rest", "api", "user", "watch", kind, id];
        let reply: Watching = self
            .transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await?;
        Ok(reply.watching)
    }

    /// Has someone watch an item. `POST /wiki/rest/api/user/watch/{kind}/{id}`.
    ///
    /// Without an account id this is about the caller. Anybody else takes an
    /// administrator.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn watch(&self, target: WatchTarget<'_>, account_id: Option<&str>) -> Result<()> {
        self.set_watch(Method::POST, target, account_id).await
    }

    /// Has someone stop watching an item. `DELETE
    /// /wiki/rest/api/user/watch/{kind}/{id}`.
    ///
    /// Without an account id this is about the caller. Anybody else takes an
    /// administrator.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn unwatch(&self, target: WatchTarget<'_>, account_id: Option<&str>) -> Result<()> {
        self.set_watch(Method::DELETE, target, account_id).await
    }

    /// Starts or ends a watch.
    async fn set_watch(
        &self,
        method: Method,
        target: WatchTarget<'_>,
        account_id: Option<&str>,
    ) -> Result<()> {
        let query = account(account_id);
        let (kind, id) = target.segments();
        let segments = ["wiki", "rest", "api", "user", "watch", kind, id];
        // Watching twice is the same as watching once, whichever method says it.
        self.transport
            .apply(
                TransportRequest::new(method, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .headers(no_xsrf_check()),
            )
            .await
    }

    /// Starts to convert content to another representation, and returns the id to read
    /// the result with. `POST /wiki/rest/api/contentbody/convert/async/{to}`.
    ///
    /// Confluence converts `storage` and `atlas_doc_format` to each other and to
    /// `view`, `export_view`, `styled_view` and `editor`, and `editor` to `storage`. It
    /// keeps the result for five minutes.
    ///
    /// This is never sent again by itself, even with retries enabled, because each
    /// submission can start a task of its own.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn start_conversion(
        &self,
        body: &BodyInput,
        to: &str,
        options: &ConversionOptions,
    ) -> Result<String> {
        let query = options.pairs();
        let body = serde_json::to_value(body)?;
        let segments = ["wiki", "rest", "api", "contentbody", "convert", "async", to];
        let started: ConversionStarted = self
            .transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body),
            )
            .await?;
        Ok(started.async_id)
    }

    /// Reads the result of a conversion, or that it is not there yet. `GET
    /// /wiki/rest/api/contentbody/convert/async/{conversion_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_conversion(&self, conversion_id: &str) -> Result<Conversion> {
        let segments = [
            "wiki",
            "rest",
            "api",
            "contentbody",
            "convert",
            "async",
            conversion_id,
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }
}
