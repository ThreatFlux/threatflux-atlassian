//! Request-journal tests for read retries and the write boundary.

use std::time::Duration;

use serde_json::json;
use threatflux_atlassian_sdk::confluence::{BodyInput, ConversionOptions};
use threatflux_atlassian_sdk::search::{SearchIssue, SearchRequest};
use threatflux_atlassian_sdk::v3::IssuePropertyKey;
use threatflux_atlassian_sdk::{
    AtlassianClient, AtlassianConfig, AtlassianError, DiagnosticsPolicy, HostPolicy,
    ResponseDiagnostics,
};
use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

fn client(mock: &JiraMock, retries: u32) -> AtlassianClient {
    client_with_timeout(mock, retries, Duration::from_secs(30))
}

fn client_with_timeout(mock: &JiraMock, retries: u32, timeout: Duration) -> AtlassianClient {
    let config = AtlassianConfig::builder()
        .timeout(timeout)
        .base_url(mock.uri())
        .username("test@example.com")
        .api_token("inert-test-token")
        .host_policy(HostPolicy::Loopback)
        .retries(retries, Duration::ZERO)
        .build()
        .unwrap();
    AtlassianClient::new(config).unwrap()
}

#[tokio::test]
async fn enhanced_search_replays_the_same_read_after_throttling_and_transient_failure() {
    let mock = JiraMock::start().await;
    mock.script(
        "POST",
        "/rest/api/3/search/jql",
        vec![
            Step::status(429).header("Retry-After", "0"),
            Step::status(503),
            Step::json(200, &json!({"issues": [], "isLast": true})),
        ],
    )
    .await;

    let request = SearchRequest::new("project = TEST");
    let page = client(&mock, 2).search_jql(&request).await.unwrap();
    assert_eq!(page.issues, [] as [SearchIssue; 0]);
    let journal = mock.journal().await;
    assert_eq!(journal.len(), 3);
    assert!(journal.iter().all(|entry| entry.body == journal[0].body));
}

#[tokio::test]
async fn a_read_returns_the_last_failure_after_its_retry_budget() {
    let mock = JiraMock::start().await;
    mock.script(
        "GET",
        "/rest/api/2/issue/TEST-1",
        vec![Step::status(502), Step::status(504)],
    )
    .await;

    let error = client(&mock, 1).get_issue("TEST-1").await.unwrap_err();
    assert!(matches!(
        error,
        AtlassianError::JiraApi {
            code: Some(504),
            ..
        }
    ));
    assert_eq!(mock.journal().await.len(), 2);
}

#[tokio::test]
async fn a_read_with_a_long_server_delay_surfaces_the_original_response() {
    let mock = JiraMock::start().await;
    mock.stub(
        "GET",
        "/rest/api/2/issue/TEST-1",
        Step::status(429).header("Retry-After", "61"),
    )
    .await;

    let error = client(&mock, 3).get_issue("TEST-1").await.unwrap_err();
    assert!(matches!(error, AtlassianError::RateLimit { .. }));
    assert_eq!(mock.journal().await.len(), 1);
}

#[tokio::test]
async fn a_refused_write_says_which_limit_it_hit_and_how_long_to_wait() {
    let mock = JiraMock::start().await;
    mock.stub(
        "PUT",
        "/rest/api/2/issue/TEST-1/assignee",
        Step::status(429)
            .header("Retry-After", "7")
            .header("RateLimit-Reason", "jira-per-issue-on-write")
            .header("X-RateLimit-Limit", "20")
            .header("X-RateLimit-Remaining", "0")
            .header("X-RateLimit-Reset", "2026-12-29T14:30:00Z"),
    )
    .await;

    let error = client(&mock, 3)
        .assign_issue("TEST-1", None)
        .await
        .unwrap_err();

    assert_eq!(error.status_code(), Some(429));
    assert_eq!(error.retry_after(), Some(Duration::from_secs(7)));
    assert!(
        error.to_string().contains("retry after 7 seconds"),
        "{error}"
    );
    let diagnostics = error.diagnostics().expect("a 429 records its head");
    assert_eq!(
        diagnostics.rate_limit_reason.as_deref(),
        Some("jira-per-issue-on-write")
    );
    assert_eq!(diagnostics.rate_limit_limit, Some(20));
    assert_eq!(diagnostics.rate_limit_remaining, Some(0));
    assert_eq!(
        diagnostics.rate_limit_reset.as_deref(),
        Some("2026-12-29T14:30:00Z")
    );
    assert_eq!(mock.journal().await.len(), 1, "a write is never repeated");
}

#[tokio::test]
async fn a_missing_and_a_forbidden_issue_keep_their_diagnostics() {
    for status in [403, 404] {
        let mock = JiraMock::start().await;
        mock.stub(
            "GET",
            "/rest/api/2/issue/TEST-1",
            Step::json(status, &json!({"errorMessages": ["You cannot see this"]})),
        )
        .await;

        let error = client(&mock, 0)
            .with_diagnostics(DiagnosticsPolicy::JiraErrorFields)
            .get_issue("TEST-1")
            .await
            .unwrap_err();

        assert_eq!(error.status_code(), Some(status));
        assert_eq!(
            error.diagnostics().and_then(ResponseDiagnostics::detail),
            Some("You cannot see this".to_string())
        );
    }
}

#[tokio::test]
async fn a_property_write_is_never_replayed_by_the_read_policy() {
    let mock = JiraMock::start().await;
    mock.stub(
        "PUT",
        "/rest/api/3/issue/TEST-1/properties/example",
        Step::status(503).header("Retry-After", "0"),
    )
    .await;

    let property = IssuePropertyKey::new("example").unwrap();
    let error = client(&mock, 3)
        .v3()
        .set_property("TEST-1", &property, &json!({"state": "inert"}))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        AtlassianError::JiraApi {
            code: Some(503),
            ..
        }
    ));
    assert_eq!(mock.journal().await.len(), 1);
}

/// Confluence can have accepted a conversion whose reply never arrived, and a second
/// submission would start a second task.
#[tokio::test]
async fn a_conversion_is_submitted_once_and_its_result_is_read_with_retries() {
    const CONVERSION: &str = "/wiki/rest/api/contentbody/convert/async";
    let mock = JiraMock::start().await;
    let late = Step::json(200, &json!({"asyncId": "a-1"})).delay(Duration::from_secs(2));
    mock.stub("POST", &format!("{CONVERSION}/view"), late).await;
    mock.script(
        "GET",
        &format!("{CONVERSION}/a-1"),
        vec![
            Step::status(503),
            Step::json(200, &json!({"value": "<p>Hi</p>", "status": "COMPLETED"})),
        ],
    )
    .await;

    let hasty = client_with_timeout(&mock, 2, Duration::from_millis(300));
    let submitted = hasty
        .confluence()
        .start_conversion(
            &BodyInput::storage("<p>Hi</p>"),
            "view",
            &ConversionOptions::new().with_allow_cache(false),
        )
        .await;
    assert!(submitted.is_err(), "the reply came too late");
    assert_eq!(mock.journal().await.len(), 1);

    let patient = client(&mock, 2);
    let result = patient.confluence().get_conversion("a-1").await.unwrap();
    assert_eq!(result.status.as_deref(), Some("COMPLETED"));
    assert_eq!(mock.journal().await.len(), 3);
}
