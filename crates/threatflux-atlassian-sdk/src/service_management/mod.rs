//! Jira Service Management: customer requests, request types, queues and
//! organizations.
//!
//! Reached through
//! [`AtlassianClient::service_management`](crate::AtlassianClient::service_management).
//!
//! ```rust,no_run
//! use threatflux_atlassian_sdk::service_management::{
//!     AttachFiles, CommentVisibility, CreateCustomerRequest, RequestQuery,
//! };
//! use threatflux_atlassian_sdk::{AtlassianClient, UploadFile};
//!
//! # async fn example() -> threatflux_atlassian_sdk::Result<()> {
//! let client = AtlassianClient::from_env()?;
//! let desk = client.service_management();
//!
//! let request = desk
//!     .create_request(
//!         &CreateCustomerRequest::new("10", "25")
//!             .with_field("summary", "Request JSD help via REST")
//!             .with_field("description", "I need a new mouse for my Mac"),
//!     )
//!     .await?;
//!
//! // Attaching a file takes two calls. The ids stay in `uploaded`, so a second
//! // call that fails can be repeated without sending the files again.
//! let files = vec![UploadFile::read("screenshot.png").await?];
//! let uploaded = desk.attach_temporary_files("10", files).await?;
//! desk.attach_files(
//!     &request.issue_key,
//!     &AttachFiles::from_uploads(&uploaded, CommentVisibility::Public),
//! )
//! .await?;
//!
//! let mut query = RequestQuery::new().with_service_desk_id("10");
//! loop {
//!     let page = desk.list_requests(&query).await?;
//!     for request in &page.values {
//!         println!("{}", request.issue_key);
//!     }
//!     let Some(start) = page.next_start() else {
//!         break;
//!     };
//!     query = query.with_start(start);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Naming a service desk
//!
//! Every method that takes a `service_desk` accepts its id, the key of its project,
//! or either spelled out as `serviceDeskId:15`, `projectKey:ABC` or
//! `projectId:10012`. The query options and the members of a request take the id.
//!
//! # Experimental routes
//!
//! Atlassian marks some of these routes experimental: they can change without
//! notice, and they answer 412 unless a request opts in. The methods for them say
//! so, and send the header that opts in.

mod model;
mod organization;
mod request;

pub use model::{
    AllRequestTypesQuery, Approval, ApprovalDecision, Approver, Article, ArticleContent,
    ArticleQuery, ArticleSource, AssetsWorkspace, AttachedFiles, AttachmentLinks,
    CheckRequestTypePermissions, CommentQuery, CommentVisibility, CreateCustomer,
    CreateCustomerRequest, CreateRequestType, CustomerQuery, CustomerRequest, CustomerTransition,
    EntityProperty, Feedback, FeedbackComment, FieldError, FieldValue, FormAnswer, FormError,
    FormErrorContext, IconLinks, Links, NotificationSubscription, Organization, OrganizationQuery,
    PageLinks, PageQuery, PropertyKey, PropertyKeys, Queue, QueueIssue, QueueQuery, RenderedBody,
    RequestAction, RequestActions, RequestAttachment, RequestComment, RequestFieldValue,
    RequestForm, RequestLinks, RequestQuery, RequestStatus, RequestType, RequestTypeField,
    RequestTypeFields, RequestTypeGroup, RequestTypeIcon, RequestTypePermissions, RequestTypeQuery,
    RequestValidation, ServiceDate, ServiceDesk, ServiceDuration, ServicePage, ServiceUser,
    SlaCycle, SlaInformation, SoftwareInfo, TemporaryAttachment, TemporaryAttachments, UserLinks,
    MAX_SERVICE_DESKS_PER_QUERY,
};
pub use request::AttachFiles;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{multipart, Method};
use serde_json::Value;

use crate::client::{Idempotency, Transport, TransportRequest};
use crate::error::{AtlassianError, Result};
use crate::upload::UploadFile;

/// The header that opts in to an experimental route.
fn experimental() -> HeaderMap {
    HeaderMap::from_iter([(
        HeaderName::from_static("x-experimentalapi"),
        HeaderValue::from_static("opt-in"),
    )])
}

/// The query that expands `names`, or none.
fn expansion(names: &[&str]) -> Vec<(&'static str, String)> {
    if names.is_empty() {
        Vec::new()
    } else {
        vec![("expand", names.join(","))]
    }
}

/// The query of a knowledge base search.
fn article_pairs(text: &str, options: &ArticleQuery) -> Vec<(&'static str, String)> {
    let mut pairs = options.pairs();
    if options.highlight.is_none() {
        // Atlassian marks it as required.
        pairs.push(("highlight", false.to_string()));
    }
    pairs.push(("query", text.to_string()));
    pairs
}

/// The Service Management endpoints, borrowed from an
/// [`AtlassianClient`](crate::AtlassianClient).
#[derive(Debug, Clone, Copy)]
pub struct ServiceManagement<'a> {
    transport: &'a Transport,
}

impl<'a> ServiceManagement<'a> {
    /// Borrows `transport` for the duration of a call.
    pub(crate) const fn new(transport: &'a Transport) -> Self {
        Self { transport }
    }

    /// Reads the Service Management version of the site. `GET
    /// /rest/servicedeskapi/info`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_info(&self) -> Result<SoftwareInfo> {
        let segments = ["rest", "servicedeskapi", "info"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the Assets workspaces of the site, whose ids the Assets REST API takes.
    /// `GET /rest/servicedeskapi/assets/workspace`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_assets_workspaces(
        &self,
        options: &PageQuery,
    ) -> Result<ServicePage<AssetsWorkspace>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "assets", "workspace"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the service desks the caller can see. `GET
    /// /rest/servicedeskapi/servicedesk`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_service_desks(
        &self,
        options: &PageQuery,
    ) -> Result<ServicePage<ServiceDesk>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "servicedesk"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a service desk. `GET /rest/servicedeskapi/servicedesk/{service_desk}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_service_desk(&self, service_desk: &str) -> Result<ServiceDesk> {
        let segments = ["rest", "servicedeskapi", "servicedesk", service_desk];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the queues of a service desk. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/queue`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_queues(
        &self,
        service_desk: &str,
        options: &QueueQuery,
    ) -> Result<ServicePage<Queue>> {
        let query = options.pairs();
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "queue",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a queue, counting the requests in it if `include_count` is set. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/queue/{queue_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_queue(
        &self,
        service_desk: &str,
        queue_id: &str,
        include_count: bool,
    ) -> Result<Queue> {
        let query = [("includeCount", include_count.to_string())];
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "queue",
            queue_id,
        ];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Lists the issues in a queue, with the fields the queue shows. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/queue/{queue_id}/issue`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_queue_issues(
        &self,
        service_desk: &str,
        queue_id: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<QueueIssue>> {
        let query = options.pairs();
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "queue",
            queue_id,
            "issue",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the request types of every service desk. `GET
    /// /rest/servicedeskapi/requesttype`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_all_request_types(
        &self,
        options: &AllRequestTypesQuery,
    ) -> Result<ServicePage<RequestType>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "requesttype"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .headers(experimental()),
            )
            .await
    }

    /// Lists the request types of a service desk. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_request_types(
        &self,
        service_desk: &str,
        options: &RequestTypeQuery,
    ) -> Result<ServicePage<RequestType>> {
        let query = options.pairs();
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a request type. Expand `field` for its form. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype/{request_type_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_request_type(
        &self,
        service_desk: &str,
        request_type_id: &str,
        expand: &[&str],
    ) -> Result<RequestType> {
        let query = expansion(expand);
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
            request_type_id,
        ];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Creates a request type. `POST
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype`.
    ///
    /// Experimental. The new type is in no group, so customers do not see it until it
    /// is put in one in the project settings. In a team-managed project, create an
    /// issue type instead.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_request_type(
        &self,
        service_desk: &str,
        request_type: &CreateRequestType,
    ) -> Result<RequestType> {
        let body = serde_json::to_value(request_type)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
        ];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body)
                    .headers(experimental()),
            )
            .await
    }

    /// Deletes a request type, and takes it off every request that has it. `DELETE
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype/{request_type_id}`.
    ///
    /// Experimental. Works only for company-managed projects.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_request_type(
        &self,
        service_desk: &str,
        request_type_id: &str,
    ) -> Result<()> {
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
            request_type_id,
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe)
                    .headers(experimental()),
            )
            .await
    }

    /// Looks up which request types an account can use or administer. `POST
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype/permissions/check`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn check_request_type_permissions(
        &self,
        service_desk: &str,
        check: &CheckRequestTypePermissions,
    ) -> Result<RequestTypePermissions> {
        let body = serde_json::to_value(check)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
            "permissions",
            "check",
        ];
        self.transport
            .fetch(
                TransportRequest::new(Method::POST, &segments, Idempotency::ReadOnly)
                    .json(&body)
                    .headers(experimental()),
            )
            .await
    }

    /// Reads the fields a request of this type takes, and which it needs. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype/{request_type_id}/field`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_request_type_fields(
        &self,
        service_desk: &str,
        request_type_id: &str,
        include_hidden: bool,
    ) -> Result<RequestTypeFields> {
        let query = expansion(if include_hidden {
            &["hiddenFields"]
        } else {
            &[]
        });
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
            request_type_id,
            "field",
        ];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Lists the groups the portal of a service desk shows its request types in. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttypegroup`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_request_type_groups(
        &self,
        service_desk: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<RequestTypeGroup>> {
        let query = options.pairs();
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttypegroup",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the keys of the properties stored on a request type. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype/{request_type_id}/property`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_request_type_properties(
        &self,
        service_desk: &str,
        request_type_id: &str,
    ) -> Result<PropertyKeys> {
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
            request_type_id,
            "property",
        ];
        self.transport
            .fetch(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe)
                    .headers(experimental()),
            )
            .await
    }

    /// Reads a property of a request type. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype/{request_type_id}/property/{key}`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_request_type_property(
        &self,
        service_desk: &str,
        request_type_id: &str,
        key: &str,
    ) -> Result<EntityProperty> {
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
            request_type_id,
            "property",
            key,
        ];
        self.transport
            .fetch(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe)
                    .headers(experimental()),
            )
            .await
    }

    /// Stores a property on a request type, replacing the value it had. `PUT
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype/{request_type_id}/property/{key}`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn set_request_type_property(
        &self,
        service_desk: &str,
        request_type_id: &str,
        key: &str,
        value: &Value,
    ) -> Result<()> {
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
            request_type_id,
            "property",
            key,
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::PUT, &segments, Idempotency::Safe)
                    .json(value)
                    .headers(experimental()),
            )
            .await
    }

    /// Removes a property from a request type. `DELETE
    /// /rest/servicedeskapi/servicedesk/{service_desk}/requesttype/{request_type_id}/property/{key}`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_request_type_property(
        &self,
        service_desk: &str,
        request_type_id: &str,
        key: &str,
    ) -> Result<()> {
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "requesttype",
            request_type_id,
            "property",
            key,
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe)
                    .headers(experimental()),
            )
            .await
    }

    /// Searches the knowledge bases of every service desk. `GET
    /// /rest/servicedeskapi/knowledgebase/article`.
    ///
    /// Read on with [`ServicePage::next_cursor`].
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn search_articles(
        &self,
        text: &str,
        options: &ArticleQuery,
    ) -> Result<ServicePage<Article>> {
        let query = article_pairs(text, options);
        let segments = ["rest", "servicedeskapi", "knowledgebase", "article"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Searches the knowledge base of a service desk. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/knowledgebase/article`.
    ///
    /// Read on with [`ServicePage::next_cursor`].
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn search_service_desk_articles(
        &self,
        service_desk: &str,
        text: &str,
        options: &ArticleQuery,
    ) -> Result<ServicePage<Article>> {
        let query = article_pairs(text, options);
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "knowledgebase",
            "article",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads the body of a knowledge base article, as the customer portal shows it.
    /// `GET /rest/servicedeskapi/knowledgebase/article/view/{page_id}`.
    ///
    /// Atlassian documents only that this answers with a string, so the body is handed
    /// over as it arrived.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn view_article(&self, page_id: &str) -> Result<Vec<u8>> {
        let segments = [
            "rest",
            "servicedeskapi",
            "knowledgebase",
            "article",
            "view",
            page_id,
        ];
        self.transport
            .download(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Uploads files that can then be attached to a request of this service desk.
    /// `POST
    /// /rest/servicedeskapi/servicedesk/{service_desk}/attachTemporaryFile`.
    ///
    /// The files are on no request yet. [`attach_files`](Self::attach_files) puts them
    /// on one, and [`FormAnswer::files`] takes their ids when a request is raised.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if `files` is empty, before anything is sent.
    /// Otherwise whatever the transport returns.
    pub async fn attach_temporary_files(
        &self,
        service_desk: &str,
        files: Vec<UploadFile>,
    ) -> Result<TemporaryAttachments> {
        if files.is_empty() {
            return Err(AtlassianError::validation("there is no file to upload"));
        }
        let form = files
            .into_iter()
            .fold(multipart::Form::new(), |form, file| {
                form.part("file", file.into_part())
            });
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "attachTemporaryFile",
        ];
        // The route is not marked experimental, but Atlassian's own example of it
        // still opts in, and the header is ignored where it is not needed.
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .multipart(form)
                    .headers(experimental()),
            )
            .await
    }
}
