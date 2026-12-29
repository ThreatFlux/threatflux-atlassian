//! Customer requests and what hangs off them.

use reqwest::Method;
use serde_json::{json, Value};

use super::organization::accounts_body;
use super::{
    expansion, experimental, Approval, ApprovalDecision, AttachedFiles, CommentQuery,
    CommentVisibility, CreateCustomerRequest, CustomerRequest, CustomerTransition, Feedback,
    NotificationSubscription, PageQuery, RequestAttachment, RequestComment, RequestQuery,
    RequestStatus, RequestValidation, ServiceManagement, ServicePage, ServiceUser, SlaInformation,
    TemporaryAttachments,
};
use crate::client::{Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};

/// The page size sent where Atlassian marks the page as required.
const DEFAULT_LIMIT: u64 = 50;

/// Uploaded files to put on a request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttachFiles {
    /// Ids from [`attach_temporary_files`](ServiceManagement::attach_temporary_files).
    pub temporary_attachment_ids: Vec<String>,
    /// Who can see the files and the comment. A customer can only attach publicly.
    pub visibility: CommentVisibility,
    /// Text of the comment that carries the files.
    pub comment: Option<String>,
}

impl AttachFiles {
    /// Attaches the files with these temporary ids.
    pub fn new(
        temporary_attachment_ids: impl IntoIterator<Item = impl Into<String>>,
        visibility: CommentVisibility,
    ) -> Self {
        Self {
            temporary_attachment_ids: temporary_attachment_ids
                .into_iter()
                .map(Into::into)
                .collect(),
            visibility,
            comment: None,
        }
    }

    /// Attaches every file of an upload.
    pub fn from_uploads(uploads: &TemporaryAttachments, visibility: CommentVisibility) -> Self {
        let ids = uploads
            .temporary_attachments
            .iter()
            .map(|file| file.temporary_attachment_id.as_str());
        Self::new(ids, visibility)
    }

    /// Sets [`comment`](Self::comment).
    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// The body Jira takes.
    fn body(&self) -> Result<Value> {
        if self.temporary_attachment_ids.is_empty() {
            return Err(AtlassianError::validation(
                "there is no temporary attachment id to send",
            ));
        }
        Ok(with_comment(
            json!({
                "temporaryAttachmentIds": self.temporary_attachment_ids,
                "public": self.visibility.is_public(),
            }),
            self.comment.as_deref(),
        ))
    }
}

/// Adds the comment that goes along with an attachment or a transition.
fn with_comment(mut body: Value, comment: Option<&str>) -> Value {
    if let Some(comment) = comment {
        body["additionalComment"] = json!({ "body": comment });
    }
    body
}

/// The page of a list that Atlassian marks `start` and `limit` as required for.
fn whole_page(options: &PageQuery) -> [(&'static str, String); 2] {
    [
        ("start", options.start.unwrap_or(0).to_string()),
        ("limit", options.limit.unwrap_or(DEFAULT_LIMIT).to_string()),
    ]
}

/// The body of a rating.
fn feedback_body(rating: u8, comment: Option<&str>) -> Result<Value> {
    if !(1..=5).contains(&rating) {
        return Err(AtlassianError::validation(format!(
            "a rating is from 1 to 5, not {rating}"
        )));
    }
    let mut body = json!({ "type": "csat", "rating": rating });
    if let Some(comment) = comment {
        body["comment"] = json!({ "body": comment });
    }
    Ok(body)
}

/// The body of a request to raise or to check.
fn request_body(request: &CreateCustomerRequest) -> Result<Value> {
    if let Some(form) = &request.form {
        form.validate()?;
    }
    Ok(serde_json::to_value(request)?)
}

impl ServiceManagement<'_> {
    /// Lists customer requests, the one with the latest activity first. `GET
    /// /rest/servicedeskapi/request`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for more than
    /// [`MAX_SERVICE_DESKS_PER_QUERY`](super::MAX_SERVICE_DESKS_PER_QUERY) service
    /// desks, for service desks named both ways, and for a request type without exactly
    /// one service desk, before anything is sent. Otherwise whatever the transport
    /// returns.
    pub async fn list_requests(
        &self,
        options: &RequestQuery,
    ) -> Result<ServicePage<CustomerRequest>> {
        options.validate()?;
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "request"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a customer request. See [`RequestQuery::expand`] for what can be expanded.
    /// `GET /rest/servicedeskapi/request/{request}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_request(&self, request: &str, expand: &[&str]) -> Result<CustomerRequest> {
        let query = expansion(expand);
        let segments = ["rest", "servicedeskapi", "request", request];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Raises a customer request. `POST /rest/servicedeskapi/request`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a form answer whose rich text breaks the
    /// nesting rules, before anything is sent. Otherwise whatever the transport returns.
    pub async fn create_request(&self, request: &CreateCustomerRequest) -> Result<CustomerRequest> {
        let body = request_body(request)?;
        let segments = ["rest", "servicedeskapi", "request"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Checks a customer request the way [`create_request`](Self::create_request)
    /// would, without raising it. `POST /rest/servicedeskapi/request/validate`.
    ///
    /// Jira answers a request that would be refused with a 400, so that is an error
    /// here and not a [`RequestValidation`] with `valid` unset. Its body says what is
    /// wrong with which field;
    /// [`DiagnosticsPolicy::IncludeBody`](crate::DiagnosticsPolicy::IncludeBody) keeps
    /// it on the error.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a form answer whose rich text breaks the
    /// nesting rules, before anything is sent. Otherwise whatever the transport returns,
    /// which includes a 400 for a request that is not valid.
    pub async fn validate_request(
        &self,
        request: &CreateCustomerRequest,
    ) -> Result<RequestValidation> {
        let body = request_body(request)?;
        let segments = ["rest", "servicedeskapi", "request", "validate"];
        self.transport
            .fetch(
                TransportRequest::new(Method::POST, &segments, Idempotency::ReadOnly).json(&body),
            )
            .await
    }

    /// Lists the comments on a request. A customer sees only public ones. `GET
    /// /rest/servicedeskapi/request/{request}/comment`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_comments(
        &self,
        request: &str,
        options: &CommentQuery,
    ) -> Result<ServicePage<RequestComment>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "request", request, "comment"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a comment. Expand `attachment` or `renderedBody` for more of it. `GET
    /// /rest/servicedeskapi/request/{request}/comment/{comment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_comment(
        &self,
        request: &str,
        comment_id: &str,
        expand: &[&str],
    ) -> Result<RequestComment> {
        let query = expansion(expand);
        let segments = [
            "rest",
            "servicedeskapi",
            "request",
            request,
            "comment",
            comment_id,
        ];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Comments on a request. A public comment notifies the customer. `POST
    /// /rest/servicedeskapi/request/{request}/comment`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_comment(
        &self,
        request: &str,
        text: &str,
        visibility: CommentVisibility,
    ) -> Result<RequestComment> {
        let body = json!({ "body": text, "public": visibility.is_public() });
        let segments = ["rest", "servicedeskapi", "request", request, "comment"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Lists the attachments of a request. A customer sees only public ones. `GET
    /// /rest/servicedeskapi/request/{request}/attachment`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_attachments(
        &self,
        request: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<RequestAttachment>> {
        let query = whole_page(options);
        let segments = ["rest", "servicedeskapi", "request", request, "attachment"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the files attached with a comment. `GET
    /// /rest/servicedeskapi/request/{request}/comment/{comment_id}/attachment`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_comment_attachments(
        &self,
        request: &str,
        comment_id: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<RequestAttachment>> {
        let query = options.pairs();
        let segments = [
            "rest",
            "servicedeskapi",
            "request",
            request,
            "comment",
            comment_id,
            "attachment",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .headers(experimental()),
            )
            .await
    }

    /// Puts uploaded files on a request, on a new comment. `POST
    /// /rest/servicedeskapi/request/{request}/attachment`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if there is no temporary id, before anything is
    /// sent. Otherwise whatever the transport returns.
    pub async fn attach_files(&self, request: &str, files: &AttachFiles) -> Result<AttachedFiles> {
        let body = files.body()?;
        let segments = ["rest", "servicedeskapi", "request", request, "attachment"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Downloads an attachment. [`RequestAttachment::id`] gives the id. `GET
    /// /rest/servicedeskapi/request/{request}/attachment/{attachment_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_attachment_content(
        &self,
        request: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>> {
        let segments = [
            "rest",
            "servicedeskapi",
            "request",
            request,
            "attachment",
            attachment_id,
        ];
        self.transport
            .download(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Downloads the thumbnail of an attached image. `GET
    /// /rest/servicedeskapi/request/{request}/attachment/{attachment_id}/thumbnail`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_attachment_thumbnail(
        &self,
        request: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>> {
        let segments = [
            "rest",
            "servicedeskapi",
            "request",
            request,
            "attachment",
            attachment_id,
            "thumbnail",
        ];
        self.transport
            .download(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the participants of a request. `GET
    /// /rest/servicedeskapi/request/{request}/participant`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_participants(
        &self,
        request: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<ServiceUser>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "request", request, "participant"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Adds participants to a request, and returns the first page of all of them. `POST
    /// /rest/servicedeskapi/request/{request}/participant`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if there is no account id, before anything is
    /// sent. Otherwise whatever the transport returns.
    pub async fn add_participants(
        &self,
        request: &str,
        account_ids: &[&str],
    ) -> Result<ServicePage<ServiceUser>> {
        let body = accounts_body(account_ids)?;
        let segments = ["rest", "servicedeskapi", "request", request, "participant"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Removes participants from a request, and returns the first page of those left.
    /// `DELETE /rest/servicedeskapi/request/{request}/participant`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if there is no account id, before anything is
    /// sent. Otherwise whatever the transport returns.
    pub async fn remove_participants(
        &self,
        request: &str,
        account_ids: &[&str],
    ) -> Result<ServicePage<ServiceUser>> {
        let body = accounts_body(account_ids)?;
        let segments = ["rest", "servicedeskapi", "request", request, "participant"];
        self.transport
            .store(TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Lists how a request does against its SLAs. Only agents see them. `GET
    /// /rest/servicedeskapi/request/{request}/sla`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_slas(
        &self,
        request: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<SlaInformation>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "request", request, "sla"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads how a request does against one SLA. `GET
    /// /rest/servicedeskapi/request/{request}/sla/{sla_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_sla(&self, request: &str, sla_id: &str) -> Result<SlaInformation> {
        let segments = ["rest", "servicedeskapi", "request", request, "sla", sla_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the statuses a request has had, latest first. `GET
    /// /rest/servicedeskapi/request/{request}/status`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_statuses(
        &self,
        request: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<RequestStatus>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "request", request, "status"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the steps a customer can take on a request. `GET
    /// /rest/servicedeskapi/request/{request}/transition`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_transitions(
        &self,
        request: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<CustomerTransition>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "request", request, "transition"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Takes a step on a request, with a comment if one is given. `POST
    /// /rest/servicedeskapi/request/{request}/transition`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn transition_request(
        &self,
        request: &str,
        transition_id: &str,
        comment: Option<&str>,
    ) -> Result<()> {
        let body = with_comment(json!({ "id": transition_id }), comment);
        let segments = ["rest", "servicedeskapi", "request", request, "transition"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Lists the approvals on a request. `GET
    /// /rest/servicedeskapi/request/{request}/approval`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_approvals(
        &self,
        request: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<Approval>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "request", request, "approval"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads an approval. `GET
    /// /rest/servicedeskapi/request/{request}/approval/{approval_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_approval(&self, request: &str, approval_id: &str) -> Result<Approval> {
        let segments = [
            "rest",
            "servicedeskapi",
            "request",
            request,
            "approval",
            approval_id,
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Approves or declines a request as the caller. `POST
    /// /rest/servicedeskapi/request/{request}/approval/{approval_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn answer_approval(
        &self,
        request: &str,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<Approval> {
        let body = json!({ "decision": decision.as_str() });
        let segments = [
            "rest",
            "servicedeskapi",
            "request",
            request,
            "approval",
            approval_id,
        ];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads whether the caller is told about a request. `GET
    /// /rest/servicedeskapi/request/{request}/notification`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_subscription(&self, request: &str) -> Result<NotificationSubscription> {
        let segments = ["rest", "servicedeskapi", "request", request, "notification"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Has the caller told about a request. `PUT
    /// /rest/servicedeskapi/request/{request}/notification`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn subscribe(&self, request: &str) -> Result<()> {
        let segments = ["rest", "servicedeskapi", "request", request, "notification"];
        self.transport
            .apply(TransportRequest::new(
                Method::PUT,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Stops telling the caller about a request. `DELETE
    /// /rest/servicedeskapi/request/{request}/notification`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn unsubscribe(&self, request: &str) -> Result<()> {
        let segments = ["rest", "servicedeskapi", "request", request, "notification"];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads what the customer said about how a request went. `GET
    /// /rest/servicedeskapi/request/{request}/feedback`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_feedback(&self, request: &str) -> Result<Feedback> {
        let segments = ["rest", "servicedeskapi", "request", request, "feedback"];
        self.transport
            .fetch(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe)
                    .headers(experimental()),
            )
            .await
    }

    /// Rates how a request went, from 1 to 5. Only its reporter can, once it is
    /// resolved. `POST /rest/servicedeskapi/request/{request}/feedback`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a rating outside 1 to 5, before anything is
    /// sent. Otherwise whatever the transport returns.
    pub async fn submit_feedback(
        &self,
        request: &str,
        rating: u8,
        comment: Option<&str>,
    ) -> Result<Feedback> {
        let body = feedback_body(rating, comment)?;
        let segments = ["rest", "servicedeskapi", "request", request, "feedback"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body)
                    .headers(experimental()),
            )
            .await
    }

    /// Deletes the feedback on a request. `DELETE
    /// /rest/servicedeskapi/request/{request}/feedback`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_feedback(&self, request: &str) -> Result<()> {
        let segments = ["rest", "servicedeskapi", "request", request, "feedback"];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe)
                    .headers(experimental()),
            )
            .await
    }
}
