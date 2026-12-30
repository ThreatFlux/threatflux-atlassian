//! One call against a mock, checked from what the mock received.

use std::future::Future;

use serde_json::Value;
use threatflux_atlassian_sdk::{AtlassianClient, AtlassianConfig, HostPolicy, Result};
use threatflux_atlassian_testkit::jira_mock::{JiraMock, RecordedRequest, Step};

/// A client pointed at a loopback mock.
pub fn client_for(mock: &JiraMock) -> AtlassianClient {
    let config = AtlassianConfig::builder()
        .base_url(mock.uri())
        .username("test@example.com")
        .api_token("test-token")
        .host_policy(HostPolicy::Loopback)
        .build()
        .expect("a loopback configuration builds");
    AtlassianClient::new(config).expect("a client builds")
}

/// What one call has to put on the wire, and what it is answered with.
pub struct Call {
    pub method: &'static str,
    pub path: &'static str,
    pub query: &'static [(&'static str, &'static str)],
    pub body: Option<Value>,
    /// `Value::Null` answers with an empty 204.
    pub reply: Value,
}

impl Call {
    /// A call with no query and no body, answered with an empty 204.
    pub const fn new(method: &'static str, path: &'static str) -> Self {
        Self {
            method,
            path,
            query: &[],
            body: None,
            reply: Value::Null,
        }
    }

    pub const fn query(mut self, query: &'static [(&'static str, &'static str)]) -> Self {
        self.query = query;
        self
    }

    pub fn body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }

    pub fn reply(mut self, reply: Value) -> Self {
        self.reply = reply;
        self
    }

    /// Makes the call, asserts the one request it sent, and returns its result.
    pub async fn check<T, F, Fut>(self, call: F) -> T
    where
        F: FnOnce(AtlassianClient) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.exchange(call).await.0
    }

    /// Like [`check`](Self::check), and hands back the request as well.
    pub async fn exchange<T, F, Fut>(self, call: F) -> (T, RecordedRequest)
    where
        F: FnOnce(AtlassianClient) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let route = format!("{} {}", self.method, self.path);
        let mock = JiraMock::start().await;
        let step = if self.reply.is_null() {
            Step::raw(204, b"", "application/json")
        } else {
            Step::json(200, &self.reply)
        };
        mock.stub(self.method, self.path, step).await;

        let result = call(client_for(&mock)).await;
        let mut sent = mock.journal().await;
        let result = result.unwrap_or_else(|error| panic!("{route}: {error}; sent {sent:?}"));

        assert_eq!(sent.len(), 1, "{route} is one request");
        let request = sent.remove(0);
        let mut query: Vec<_> =
            url::form_urlencoded::parse(request.query.as_deref().unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        query.sort();
        let mut expected: Vec<_> = self
            .query
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect();
        expected.sort();
        assert_eq!(query, expected, "{route} query");
        if self.body.is_some() {
            assert_eq!(request.body_json(), self.body, "{route} body");
        }
        (result, request)
    }
}
