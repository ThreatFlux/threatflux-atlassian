//! Requests to endpoints this crate has no method for.
//!
//! [`ApiRequest`] describes a call and [`AtlassianClient::request`] sends it with
//! the same credentials, host policy, timeout, read retries and error mapping as
//! every typed method. So a route Atlassian added last week, or one this crate
//! never modelled, is reachable without a second HTTP client.
//!
//! ```rust,no_run
//! use threatflux_atlassian_sdk::raw::ApiRequest;
//! use threatflux_atlassian_sdk::AtlassianClient;
//!
//! # tokio_test::block_on(async {
//! let client = AtlassianClient::from_env().unwrap();
//! let response = client
//!     .request(
//!         &ApiRequest::get(["rest", "api", "3", "issue", "KAN-7", "votes"])
//!             .with_query("expand", "voters"),
//!     )
//!     .await
//!     .unwrap();
//! println!("{}", response.json::<serde_json::Value>().unwrap());
//! # });
//! ```
//!
//! # The path is a list of segments
//!
//! Each segment is percent-encoded on its own, so an issue key or a page title
//! taken from outside can never add a path boundary or a query. A segment holds a
//! decoded value: pass `"my file.txt"`, not `"my%20file.txt"`.
//!
//! # Confluence
//!
//! A path that starts with `wiki` addresses Confluence. On a site URL it is an
//! ordinary path, and on the `api.atlassian.com` gateway the client switches from
//! the Jira product to the Confluence one.

use std::collections::BTreeMap;
use std::fmt;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use tracing::info;

use crate::client::{AtlassianClient, Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};
use crate::rest::accepted_but_unread;

/// Headers the transport owns, which a caller may not replace.
///
/// The credential is the reason for most of them: letting a request carry its own
/// `Authorization` or `Host` would step round the host policy.
const RESERVED_HEADERS: [&str; 8] = [
    "authorization",
    "connection",
    "content-length",
    "content-type",
    "cookie",
    "host",
    "proxy-authorization",
    "transfer-encoding",
];

/// The HTTP method of an [`ApiRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiMethod {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `PATCH`
    Patch,
    /// `DELETE`
    Delete,
}

impl From<ApiMethod> for Method {
    fn from(method: ApiMethod) -> Self {
        match method {
            ApiMethod::Get => Self::GET,
            ApiMethod::Post => Self::POST,
            ApiMethod::Put => Self::PUT,
            ApiMethod::Patch => Self::PATCH,
            ApiMethod::Delete => Self::DELETE,
        }
    }
}

/// One call to an Atlassian REST endpoint.
///
/// See the [module documentation](self) for what a path segment is.
#[derive(Clone, PartialEq)]
pub struct ApiRequest {
    method: ApiMethod,
    segments: Vec<String>,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Option<Value>,
    read_only: bool,
}

/// Names the parts and leaves out what they hold, path segments included: an id in
/// a path can be an email address.
impl fmt::Debug for ApiRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn names(pairs: &[(String, String)]) -> Vec<&str> {
            pairs.iter().map(|(name, _)| name.as_str()).collect()
        }
        formatter
            .debug_struct("ApiRequest")
            .field("method", &self.method)
            .field("path_segments", &self.segments.len())
            .field("query_names", &names(&self.query))
            .field("header_names", &names(&self.headers))
            .field("has_body", &self.body.is_some())
            .field("read_only", &self.read_only)
            .finish()
    }
}

impl ApiRequest {
    /// A request with `method` to the path formed by `segments`.
    pub fn new(method: ApiMethod, segments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            method,
            segments: segments.into_iter().map(Into::into).collect(),
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
            read_only: method == ApiMethod::Get,
        }
    }

    /// A `GET`, which is retried like every other read.
    pub fn get(segments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::new(ApiMethod::Get, segments)
    }

    /// A `POST`, which is sent once.
    pub fn post(segments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::new(ApiMethod::Post, segments)
    }

    /// A `PUT`, which is sent once.
    pub fn put(segments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::new(ApiMethod::Put, segments)
    }

    /// A `PATCH`, which is sent once.
    pub fn patch(segments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::new(ApiMethod::Patch, segments)
    }

    /// A `DELETE`, which is sent once.
    pub fn delete(segments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::new(ApiMethod::Delete, segments)
    }

    /// Adds a query parameter. A repeated name is sent once per value.
    #[must_use]
    pub fn with_query(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((name.into(), value.into()));
        self
    }

    /// Adds a request header, such as `X-ExperimentalApi`.
    ///
    /// The headers that carry the credential or frame the body belong to the
    /// transport, and sending a request that sets one is a validation error.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the JSON body.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Parse`] if `body` cannot be serialized.
    pub fn with_json(mut self, body: &impl Serialize) -> Result<Self> {
        self.body = Some(serde_json::to_value(body)?);
        Ok(self)
    }

    /// Marks a `POST` as a read, which lets it be retried after a transient failure.
    ///
    /// Only for an endpoint that changes nothing, such as a search that takes its
    /// query in the body. A write marked this way can be applied twice. The mark has
    /// no effect on a `PUT`, `PATCH` or `DELETE`, which are always writes.
    #[must_use]
    pub const fn read_only(mut self) -> Self {
        self.read_only = matches!(self.method, ApiMethod::Get | ApiMethod::Post);
        self
    }

    /// The caller's headers in the form the transport sends, or why one is refused.
    fn header_map(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        for (name, value) in &self.headers {
            let name = HeaderName::try_from(name.as_str())
                .map_err(|_| AtlassianError::validation("a request header name is not valid"))?;
            if RESERVED_HEADERS.contains(&name.as_str()) {
                return Err(AtlassianError::validation(format!(
                    "the {name} header is set by the client and cannot be replaced"
                )));
            }
            let value = HeaderValue::from_str(value).map_err(|_| {
                AtlassianError::validation(format!("the value of the {name} header is not valid"))
            })?;
            headers.append(name, value);
        }
        Ok(headers)
    }
}

/// A successful answer to an [`ApiRequest`].
///
/// A failing status never reaches this type: it is an [`AtlassianError`], as from
/// any other method.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

/// Names the parts and leaves their values out: a cookie or a payload in a log is
/// what a caller who formats a response does not expect.
impl fmt::Debug for ApiResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApiResponse")
            .field("status", &self.status)
            .field("header_names", &self.headers.keys())
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl ApiResponse {
    /// The HTTP status code.
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// The value of the response header `name`, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// The body as it arrived. Empty for a 204.
    pub fn bytes(&self) -> &[u8] {
        &self.body
    }

    /// Consumes the response and returns its body.
    pub fn into_bytes(self) -> Vec<u8> {
        self.body
    }

    /// Reads the body as JSON.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Parse`] if the body is empty or is not a `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

impl AtlassianClient {
    /// Sends `request` and returns the answer.
    ///
    /// The escape hatch for an endpoint this crate has no method for. See
    /// [`raw`](crate::raw) for an example and for how paths are written.
    ///
    /// A `GET`, and a `POST` marked [`read_only`](ApiRequest::read_only), is
    /// retried after a transient failure like every read. Anything else is sent
    /// once.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a path segment or header that cannot be
    /// sent, before any request is made. Otherwise whatever the transport returns.
    pub async fn request(&self, request: &ApiRequest) -> Result<ApiResponse> {
        info!(
            "Sending a {:?} request to an unmodelled endpoint",
            request.method
        );

        if request.segments.is_empty() {
            return Err(AtlassianError::validation(
                "a request needs at least one path segment",
            ));
        }
        let headers = request.header_map()?;
        let segments: Vec<&str> = request.segments.iter().map(String::as_str).collect();
        let idempotency = if request.read_only {
            Idempotency::ReadOnly
        } else {
            Idempotency::UnsafeWrite
        };

        let mut outbound = TransportRequest::new(request.method.into(), &segments, idempotency)
            .pairs(&request.query)
            .headers(headers);
        if let Some(body) = &request.body {
            outbound = outbound.json(body);
        }

        let response = self.transport().send(outbound).await?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned()))
            })
            .collect();
        let body = response.bytes().await.map_err(|cause| {
            if request.read_only {
                cause.into()
            } else {
                accepted_but_unread(status, cause)
            }
        })?;
        Ok(ApiResponse {
            status,
            headers,
            body: body.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AtlassianConfig, HostPolicy};
    use serde_json::json;
    use std::time::Duration;
    use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

    fn client_for(mock: &JiraMock) -> AtlassianClient {
        let config = AtlassianConfig::builder()
            .base_url(mock.uri())
            .username("test@example.com")
            .api_token("test-token")
            .host_policy(HostPolicy::Loopback)
            .retries(2, Duration::ZERO)
            .build()
            .expect("a loopback config builds");
        AtlassianClient::new(config).expect("a client builds")
    }

    #[tokio::test]
    async fn a_request_carries_its_method_query_headers_and_body() {
        let mock = JiraMock::start().await;
        mock.stub(
            "POST",
            "/rest/api/3/thing/a%2Fb",
            Step::json(201, &json!({"id": 1})).header("X-Trace", "t-1"),
        )
        .await;

        let response = client_for(&mock)
            .request(
                &ApiRequest::post(["rest", "api", "3", "thing", "a/b"])
                    .with_query("expand", "one")
                    .with_query("expand", "two words")
                    .with_header("X-ExperimentalApi", "opt-in")
                    .with_json(&json!({"name": "n"}))
                    .expect("serializes"),
            )
            .await
            .expect("the request succeeds");

        assert_eq!(response.status(), 201);
        assert_eq!(response.header("x-trace"), Some("t-1"));
        assert_eq!(response.json::<Value>().expect("json"), json!({"id": 1}));
        let sent = mock.journal().await.remove(0);
        assert_eq!(sent.query.as_deref(), Some("expand=one&expand=two+words"));
        assert_eq!(sent.body_json(), Some(json!({"name": "n"})));
        assert_eq!(
            sent.headers.get("x-experimentalapi").map(String::as_str),
            Some("opt-in")
        );
        assert!(sent.headers.contains_key("authorization"));
    }

    #[tokio::test]
    async fn a_write_is_sent_once_and_a_marked_read_is_retried() {
        let mock = JiraMock::start().await;
        mock.stub("POST", "/write", Step::status(503)).await;
        mock.script(
            "POST",
            "/read",
            vec![Step::status(503), Step::json(200, &json!([]))],
        )
        .await;
        let client = client_for(&mock);

        assert!(client.request(&ApiRequest::post(["write"])).await.is_err());
        client
            .request(&ApiRequest::post(["read"]).read_only())
            .await
            .expect("the second attempt answers");

        mock.assert_call_count("POST", "/write", 1).await;
        mock.assert_call_count("POST", "/read", 2).await;
    }

    #[tokio::test]
    async fn a_request_that_cannot_be_sent_safely_is_refused_locally() {
        let mock = JiraMock::start().await;
        let client = client_for(&mock);
        let none: [&str; 0] = [];

        for request in [
            ApiRequest::get(none),
            ApiRequest::get(["rest", "..", "secret"]),
            ApiRequest::get(["rest"]).with_header("Authorization", "Bearer x"),
            ApiRequest::get(["rest"]).with_header("Host", "evil.example"),
            ApiRequest::get(["rest"]).with_header("X-Ok", "a\r\nb"),
        ] {
            assert!(
                matches!(
                    client.request(&request).await,
                    Err(AtlassianError::Validation { .. })
                ),
                "{request:?}"
            );
        }
        assert_eq!(mock.journal().await.len(), 0);
    }

    #[tokio::test]
    async fn an_empty_answer_is_a_success_without_json() {
        let mock = JiraMock::start().await;
        mock.stub("DELETE", "/thing", Step::status(204)).await;

        let response = client_for(&mock)
            .request(&ApiRequest::delete(["thing"]))
            .await
            .expect("a 204 is a success");

        assert_eq!(response.status(), 204);
        assert_eq!(response.bytes(), b"");
        assert!(response.json::<Value>().is_err());
    }

    #[tokio::test]
    async fn debug_output_holds_no_value_of_either_side() {
        let mock = JiraMock::start().await;
        let reply = Step::json(200, &json!({"secret": "sentinel-reply"}))
            .header("Set-Cookie", "session=sentinel-cookie");
        mock.stub("POST", "/rest/sentinel-path", reply).await;
        let request = ApiRequest::post(["rest", "sentinel-path"])
            .with_query("token", "sentinel-query")
            .with_header("X-Custom", "sentinel-header")
            .with_json(&json!({"secret": "sentinel-body"}))
            .expect("serializes");

        let response = client_for(&mock).request(&request).await.expect("a reply");

        let rendered = format!("{request:?} {request:#?} {response:?} {response:#?}");
        assert!(!rendered.contains("sentinel"), "{rendered}");
        for name in ["token", "X-Custom", "set-cookie", "200"] {
            assert!(rendered.contains(name), "{name}: {rendered}");
        }
        assert_eq!(
            response.header("Set-Cookie"),
            Some("session=sentinel-cookie")
        );
    }

    /// The connection breaks after the status arrived, so the write was made.
    #[tokio::test]
    async fn a_write_whose_reply_breaks_off_says_that_it_was_accepted() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert!(stream.read(&mut request).await.unwrap() > 0);
                stream
                    .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 99\r\n\r\n{\"id\"")
                    .await
                    .unwrap();
            }
        };
        let config = AtlassianConfig::builder()
            .base_url(format!("http://{address}"))
            .username("test@example.com")
            .api_token("test-token")
            .host_policy(HostPolicy::Loopback)
            .build()
            .unwrap();
        let client = AtlassianClient::new(config).unwrap();
        let calls = async {
            let path = ["rest", "api", "3", "thing"];
            let write = client
                .request(&ApiRequest::new(ApiMethod::Post, path))
                .await;
            let marked = client.request(&ApiRequest::patch(path).read_only()).await;
            let read = client.request(&ApiRequest::get(path)).await;
            ([write, marked].map(Result::unwrap_err), read.unwrap_err())
        };

        let ((), (writes, read)) = tokio::join!(server, calls);

        for write in writes {
            assert!(write.to_string().contains("accepted a write"), "{write}");
            assert_eq!(write.status_code(), Some(201));
            assert!(!write.is_retryable());
        }
        assert!(!read.to_string().contains("accepted a write"), "{read}");
    }
}
