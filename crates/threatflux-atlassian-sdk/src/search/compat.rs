//! The offset-shaped search and project listing, kept working on Jira Cloud.
//!
//! [`search_issues`](AtlassianClient::search_issues),
//! [`get_project_issues`](AtlassianClient::get_project_issues) and
//! [`get_projects`](AtlassianClient::get_projects) predate enhanced search. Their
//! signatures promise an offset, a total and a plain list, and Jira Cloud no
//! longer has a route that answers in those terms: `GET /rest/api/2/search` was
//! removed, and `GET /rest/api/2/project` is deprecated.
//!
//! So on Cloud these methods walk the current routes and assemble the old answer.
//! A Data Center deployment still has the old routes and has neither replacement,
//! so it keeps being asked the old way. [`AtlassianConfig::is_data_center`]
//! decides which.
//!
//! [`AtlassianConfig::is_data_center`]: crate::config::AtlassianConfig

use std::collections::{HashMap, HashSet};

use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use tracing::{debug, info, warn};

use super::{is_unbounded_jql, SearchRequestError, DEFAULT_MAX_PAGES, MAX_RESULTS_CEILING};
use crate::client::{preview, AtlassianClient, Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};
use crate::jql::JqlBuilder;
use crate::rest::next_offset;
use crate::types::{IssueSearchResult, JiraIssue, Project};

/// `POST /rest/api/2/search/jql`, as path segments.
///
/// The v2 spelling, because [`JiraIssue`] holds a description as the string v2
/// sends and v3 answers with a document.
const V2_SEARCH_SEGMENTS: &[&str] = &["rest", "api", "2", "search", "jql"];

/// `GET /rest/api/2/project/search`, as path segments.
const V2_PROJECT_SEARCH_SEGMENTS: &[&str] = &["rest", "api", "2", "project", "search"];

/// The field set the removed route returned by default.
const NAVIGABLE_FIELDS: &str = "*navigable";

/// Largest page `GET /rest/api/2/project/search` serves.
const PROJECT_PAGE_SIZE: usize = 100;

/// How many project pages are read before the list is given up on.
///
/// 20,000 projects at the full page size, which is more than a site is likely to
/// have and few enough requests to stop in time.
const MAX_PROJECT_PAGES: usize = 200;

/// One page of `POST /rest/api/2/search/jql`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct V2SearchPage {
    #[serde(default)]
    issues: Vec<JiraIssue>,
    #[serde(default)]
    next_page_token: Option<String>,
}

/// One page of `GET /rest/api/2/project/search`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct V2ProjectPage {
    #[serde(default)]
    start_at: Option<u64>,
    #[serde(default)]
    values: Vec<Project>,
    #[serde(default)]
    is_last: Option<bool>,
    #[serde(default)]
    total: Option<u64>,
}

/// A window of issues, and how many matched when the walk reached the end.
struct IssueWindow {
    issues: Vec<JiraIssue>,
    /// Every match, or `None` when the walk stopped before the last page.
    exact_total: Option<usize>,
    /// Matches seen, inside the window or before it.
    seen: usize,
}

impl AtlassianClient {
    /// Search for issues using JQL, by offset.
    ///
    /// On Jira Cloud this walks enhanced search, `POST /rest/api/2/search/jql`,
    /// and keeps the shape of the removed `GET /rest/api/2/search`. Three things
    /// follow from that, and [`search_jql`](Self::search_jql) or
    /// [`search_cursor`](Self::search_cursor) avoid all of them:
    ///
    /// - **An offset costs what it skips.** The endpoint pages by token only, so
    ///   the issues before `start_at` are fetched and dropped.
    /// - **[`total`](IssueSearchResult::total) is exact only when the window
    ///   reaches the last match.** Otherwise it is Jira's approximate count, which
    ///   takes one more request.
    ///   `max_results` of 0 from the start asks for that count alone, and fails if the
    ///   count does.
    /// - **The query needs a restriction.** Jira refuses an unbounded query such as
    ///   `ORDER BY created DESC`, so it is rejected here before it is sent.
    ///
    /// A Data Center host, meaning one admitted by
    /// [`HostPolicy::Allowlist`](crate::HostPolicy::Allowlist) that is not an
    /// Atlassian Cloud host, is still asked through `GET /rest/api/2/search`.
    ///
    /// # Arguments
    /// * `jql` - Jira Query Language string
    /// * `start_at` - Index of first result (for pagination)
    /// * `max_results` - Maximum number of results to return
    ///
    /// # Example
    /// ```rust,no_run
    /// use threatflux_atlassian_sdk::AtlassianClient;
    ///
    /// # tokio_test::block_on(async {
    /// # let client = AtlassianClient::from_env().unwrap();
    /// let results = client.search_issues(
    ///     "project = TEST AND status = 'To Do'",
    ///     0,
    ///     50
    /// ).await.unwrap();
    ///
    /// for issue in results.issues {
    ///     println!("{}: {}", issue.key, issue.fields.summary);
    /// }
    /// # });
    /// ```
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] for a blank or unbounded query, before any
    /// request is made. [`AtlassianError::JiraApi`] if the endpoint stops making
    /// progress, or if the window needs more than [`DEFAULT_MAX_PAGES`] pages.
    /// Otherwise whatever the transport returns.
    pub async fn search_issues(
        &self,
        jql: &str,
        start_at: u32,
        max_results: u32,
    ) -> Result<IssueSearchResult> {
        // The query is not this crate's text. A dedupe query carries the caller's
        // label scheme, and a `summary ~` term carries whatever the event that
        // produced it did, so the whole of it is exactly what must not land in an
        // `info` log that a workflow publishes.
        info!("Searching issues with a {}-character JQL query", jql.len());
        debug!("JQL query: {}", preview(jql));

        if self.transport().config().is_data_center() {
            return self
                .search_issues_by_offset(jql, start_at, max_results)
                .await;
        }

        let window = self.walk_issues(jql, start_at, max_results).await?;
        let total = match window.exact_total {
            Some(total) => total,
            // An empty window at the start asks for nothing but the count, and no
            // search ran that could stand in for it.
            None if window.seen == 0 => {
                usize::try_from(self.approximate_issue_count(jql).await?).unwrap_or(usize::MAX)
            }
            // There is at least one more match, or the walk would have reached the
            // end. That floor stands in for a count that fails, because the issues
            // themselves are already here.
            None => self
                .approximate_issue_count(jql)
                .await
                .inspect_err(|error| warn!("Counting the matches failed: {}", error.for_log()))
                .map_or(0, |count| usize::try_from(count).unwrap_or(usize::MAX))
                .max(window.seen.saturating_add(1)),
        };

        info!(
            "Found {} issues (showing {} from index {start_at})",
            total,
            window.issues.len(),
        );

        Ok(IssueSearchResult {
            total: u32::try_from(total).unwrap_or(u32::MAX),
            start_at,
            max_results,
            issues: window.issues,
        })
    }

    /// Get issues for a project.
    ///
    /// The query is built from `project_key` and sent the way
    /// [`search_issues`](Self::search_issues) sends one.
    ///
    /// # Arguments
    /// * `project_key` - Project key (e.g., "PROJ"), quoted and escaped into the
    ///   generated query by [`crate::jql`]
    /// * `limit` - Maximum number of results
    ///
    /// # Errors
    ///
    /// Returns [`AtlassianError::Validation`] when `project_key` contains U+0000,
    /// which JQL cannot represent.
    ///
    /// # Example
    /// ```rust,no_run
    /// use threatflux_atlassian_sdk::AtlassianClient;
    ///
    /// # tokio_test::block_on(async {
    /// # let client = AtlassianClient::from_env().unwrap();
    /// let issues = client.get_project_issues("TEST", 50).await.unwrap();
    /// println!("Found {} issues in project TEST", issues.len());
    /// # });
    /// ```
    pub async fn get_project_issues(
        &self,
        project_key: &str,
        limit: u32,
    ) -> Result<Vec<JiraIssue>> {
        let jql = JqlBuilder::new().eq("project", project_key)?.build()?;
        if self.transport().config().is_data_center() {
            return Ok(self.search_issues_by_offset(&jql, 0, limit).await?.issues);
        }
        Ok(self.walk_issues(&jql, 0, limit).await?.issues)
    }

    /// Get every project the credentials can see.
    ///
    /// On Jira Cloud this walks paginated `GET /rest/api/2/project/search` to its
    /// end. A Data Center host is asked through `GET /rest/api/2/project`, which
    /// Atlassian deprecated on Cloud. Use
    /// [`search_projects`](Self::search_projects) to filter, or to stop after one
    /// page.
    ///
    /// # Example
    /// ```rust,no_run
    /// use threatflux_atlassian_sdk::AtlassianClient;
    ///
    /// # tokio_test::block_on(async {
    /// # let client = AtlassianClient::from_env().unwrap();
    /// let projects = client.get_projects().await.unwrap();
    /// for project in projects {
    ///     println!("Project: {} ({})", project.name, project.key);
    /// }
    /// # });
    /// ```
    pub async fn get_projects(&self) -> Result<Vec<Project>> {
        info!("Getting accessible projects");

        let projects = if self.transport().config().is_data_center() {
            self.list_projects_at_once().await?
        } else {
            self.walk_projects().await?
        };

        info!("Retrieved {} projects", projects.len());
        Ok(projects)
    }

    /// Asks a Data Center deployment for its projects, which come in one reply.
    async fn list_projects_at_once(&self) -> Result<Vec<Project>> {
        self.transport()
            .fetch(TransportRequest::new(
                Method::GET,
                &["rest", "api", "2", "project"],
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads every page of Cloud's project search.
    ///
    /// Each page has to start where it was asked to and carry something new. A server
    /// that ignored the offset would otherwise be asked for its first page forever, or
    /// have it counted twice. A project that was created meanwhile pushes another one
    /// onto the next page, so a page may repeat some of what came before.
    async fn walk_projects(&self) -> Result<Vec<Project>> {
        let mut projects: Vec<Project> = Vec::new();
        let mut seen = HashSet::new();
        let mut start_at = 0;

        for _ in 0..MAX_PROJECT_PAGES {
            let query = [
                ("startAt", start_at.to_string()),
                ("maxResults", PROJECT_PAGE_SIZE.to_string()),
            ];
            let request =
                TransportRequest::new(Method::GET, V2_PROJECT_SEARCH_SEGMENTS, Idempotency::Safe);
            let page: V2ProjectPage = self.transport().fetch(request.pairs(&query)).await?;

            let next = next_offset(Some(start_at), page.values.len(), page.total, page.is_last);
            let moved = page.start_at.is_some_and(|served| served != start_at);
            let was_empty = page.values.is_empty();
            let known = projects.len();
            projects.extend(
                page.values
                    .into_iter()
                    .filter(|project| seen.insert(project.id.clone())),
            );
            if moved || (!was_empty && projects.len() == known) {
                return Err(AtlassianError::jira_api(
                    "Jira project search did not advance to the page it was asked for",
                    None,
                ));
            }

            match next {
                Some(next) => start_at = next,
                None => return Ok(projects),
            }
        }

        Err(AtlassianError::jira_api(
            format!("the project list needs more than {MAX_PROJECT_PAGES} pages; narrow it with search_projects"),
            None,
        ))
    }

    /// Collects up to `max_results` issues after the first `start_at`.
    async fn walk_issues(&self, jql: &str, start_at: u32, max_results: u32) -> Result<IssueWindow> {
        if jql.trim().is_empty() {
            return Err(SearchRequestError::BlankJql.into());
        }
        if is_unbounded_jql(jql) {
            return Err(SearchRequestError::UnboundedJql.into());
        }

        let skip = usize::try_from(start_at).unwrap_or(usize::MAX);
        let end = skip.saturating_add(usize::try_from(max_results).unwrap_or(usize::MAX));
        let ceiling = usize::try_from(MAX_RESULTS_CEILING).unwrap_or(usize::MAX);
        let mut window = IssueWindow {
            issues: Vec::new(),
            exact_total: None,
            seen: 0,
        };
        let mut token: Option<String> = None;
        let mut followed = HashSet::new();

        for _ in 0..DEFAULT_MAX_PAGES {
            if window.seen >= end {
                return Ok(window);
            }

            let mut body = json!({
                "jql": jql,
                "fields": [NAVIGABLE_FIELDS],
                "maxResults": (end - window.seen).min(ceiling),
            });
            if let Some(token) = &token {
                body["nextPageToken"] = json!(token);
            }
            let page: V2SearchPage = self
                .transport()
                .send(
                    TransportRequest::new(Method::POST, V2_SEARCH_SEGMENTS, Idempotency::ReadOnly)
                        .json(&body),
                )
                .await?
                .json()
                .await?;

            for issue in page.issues {
                if window.seen >= skip && window.seen < end {
                    window.issues.push(issue);
                }
                window.seen += 1;
            }

            let next = page.next_page_token.filter(|next| !next.trim().is_empty());
            let Some(next) = next else {
                window.exact_total = Some(window.seen);
                return Ok(window);
            };
            // An earlier token leads back into pages that were already collected.
            if !followed.insert(next.clone()) {
                return Err(AtlassianError::jira_api(
                    "enhanced search repeated a page token, so reading on would collect the same issues again",
                    None,
                ));
            }
            token = Some(next);
        }

        if window.seen >= end {
            return Ok(window);
        }
        Err(AtlassianError::jira_api(
            format!(
                "the requested window needs more than {DEFAULT_MAX_PAGES} pages of enhanced search; use a search cursor, which has configurable limits"
            ),
            None,
        ))
    }

    /// Runs the offset search a Data Center deployment still serves.
    async fn search_issues_by_offset(
        &self,
        jql: &str,
        start_at: u32,
        max_results: u32,
    ) -> Result<IssueSearchResult> {
        let params = HashMap::from([
            ("jql".to_string(), jql.to_string()),
            ("startAt".to_string(), start_at.to_string()),
            ("maxResults".to_string(), max_results.to_string()),
        ]);
        let response = self
            .transport()
            .send(
                TransportRequest::new(
                    Method::GET,
                    &["rest", "api", "2", "search"],
                    Idempotency::Safe,
                )
                .query(&params),
            )
            .await?;
        Ok(response.json().await?)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};
    use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

    use crate::config::{AtlassianConfig, HostPolicy};
    use crate::error::AtlassianError;
    use crate::AtlassianClient;

    use super::MAX_PROJECT_PAGES;

    const SEARCH: &str = "/rest/api/2/search/jql";
    const COUNT: &str = "/rest/api/3/search/approximate-count";
    const PROJECTS: &str = "/rest/api/2/project/search";

    fn client_for(mock: &JiraMock) -> AtlassianClient {
        let config = AtlassianConfig::builder()
            .base_url(mock.uri())
            .username("test@example.com")
            .api_token("test-token")
            .host_policy(HostPolicy::Loopback)
            .build()
            .expect("a loopback config builds");
        AtlassianClient::new(config).expect("a client builds")
    }

    fn issue(number: u32) -> Value {
        json!({
            "id": format!("{}", 10_000 + number),
            "key": format!("KAN-{number}"),
            "fields": {
                "summary": format!("Issue {number}"),
                "issuetype": {"id": "1", "name": "Task", "subtask": false},
                "status": {"id": "1", "name": "To Do"},
                "project": {"id": "1", "key": "KAN", "name": "Kanban"},
                "labels": []
            }
        })
    }

    fn page(numbers: std::ops::Range<u32>, token: Option<&str>) -> Step {
        let mut body = json!({
            "issues": numbers.map(issue).collect::<Vec<_>>(),
            "isLast": token.is_none(),
        });
        if let Some(token) = token {
            body["nextPageToken"] = json!(token);
        }
        Step::json(200, &body)
    }

    #[tokio::test]
    async fn a_search_that_reaches_the_last_page_counts_exactly() {
        let mock = JiraMock::start().await;
        mock.stub("POST", SEARCH, page(1..4, None)).await;

        let result = client_for(&mock)
            .search_issues("project = KAN", 0, 50)
            .await
            .expect("the search succeeds");

        assert_eq!(result.total, 3);
        assert_eq!(result.issues.len(), 3);
        assert_eq!(result.max_results, 50);
        let journal = mock.journal().await;
        assert_eq!(journal.len(), 1, "an exact total needs no count request");
        assert_eq!(
            journal[0].body_json(),
            Some(json!({"jql": "project = KAN", "fields": ["*navigable"], "maxResults": 50}))
        );
    }

    #[tokio::test]
    async fn an_offset_walks_tokens_and_drops_what_it_skips() {
        let mock = JiraMock::start().await;
        mock.script(
            "POST",
            SEARCH,
            vec![
                page(1..3, Some("t1")),
                // A page may be empty and still not be the last one.
                page(0..0, Some("t2")),
                page(3..5, Some("t3")),
            ],
        )
        .await;
        mock.stub("POST", COUNT, Step::json(200, &json!({"count": 40})))
            .await;

        let result = client_for(&mock)
            .search_issues("project = KAN", 1, 3)
            .await
            .expect("the search succeeds");

        let keys: Vec<_> = result
            .issues
            .iter()
            .map(|issue| issue.key.as_str())
            .collect();
        assert_eq!(keys, ["KAN-2", "KAN-3", "KAN-4"]);
        assert_eq!(result.start_at, 1);
        assert_eq!(result.total, 40, "more pages remain, so Jira is asked");
        let tokens: Vec<_> = mock
            .journal()
            .await
            .iter()
            .filter(|request| request.path == SEARCH)
            .map(|request| request.body_json().expect("json")["nextPageToken"].clone())
            .collect();
        assert_eq!(tokens, [Value::Null, json!("t1"), json!("t2")]);
    }

    /// The reply carried a token for another page, so a total equal to what was
    /// seen would tell a caller that pages by offset to stop too early.
    #[tokio::test]
    async fn a_total_says_there_is_more_even_if_the_count_is_low_or_fails() {
        for count in [
            Step::json(200, &json!({"count": 0})),
            Step::json(403, &json!({})),
        ] {
            let mock = JiraMock::start().await;
            mock.stub("POST", SEARCH, page(1..3, Some("t1"))).await;
            mock.stub("POST", COUNT, count).await;

            let result = client_for(&mock)
                .search_issues("project = KAN", 0, 2)
                .await
                .expect("the search succeeds");

            assert_eq!(result.issues.len(), 2);
            assert_eq!(result.total, 3);
        }
    }

    #[tokio::test]
    async fn a_token_from_earlier_in_the_walk_is_an_error_and_not_a_duplicate() {
        let mock = JiraMock::start().await;
        mock.script(
            "POST",
            SEARCH,
            vec![
                page(1..2, Some("a")),
                page(2..3, Some("b")),
                page(3..4, Some("a")),
            ],
        )
        .await;

        let error = client_for(&mock)
            .search_issues("project = KAN", 0, 4)
            .await
            .expect_err("the walk went round");

        assert!(
            error.to_string().contains("repeated a page token"),
            "{error}"
        );
        assert_eq!(mock.journal().await.len(), 3);
    }

    #[tokio::test]
    async fn a_window_of_no_issues_reports_the_count_itself() {
        let mock = JiraMock::start().await;
        mock.stub("POST", COUNT, Step::json(200, &json!({"count": 0})))
            .await;
        let result = client_for(&mock)
            .search_issues("project = KAN", 0, 0)
            .await
            .expect("the count succeeds");
        assert_eq!(result.total, 0, "nothing said that there is a match");
        assert_eq!(result.issues.len(), 0);

        // Nothing was fetched that could stand in for a count that fails.
        let mock = JiraMock::start().await;
        mock.stub("POST", COUNT, Step::json(403, &json!({}))).await;
        client_for(&mock)
            .search_issues("project = KAN", 0, 0)
            .await
            .expect_err("a guessed total would read as an answer");
    }

    #[tokio::test]
    async fn a_project_that_moves_to_the_next_page_is_listed_once() {
        let project = |id: u32| json!({"id": id.to_string(), "key": format!("P{id}"), "name": "P"});
        let page = |start: u32, ids: [u32; 2], last: bool| {
            let values = ids.map(project);
            Step::json(
                200,
                &json!({"startAt": start, "isLast": last, "values": values}),
            )
        };
        let mock = JiraMock::start().await;
        // A new project took a place on the first page after it was read.
        mock.script(
            "GET",
            PROJECTS,
            vec![page(0, [1, 2], false), page(2, [2, 3], true)],
        )
        .await;

        let projects = client_for(&mock).get_projects().await.expect("the list");

        let ids: Vec<_> = projects.iter().map(|project| project.id.as_str()).collect();
        assert_eq!(ids, ["1", "2", "3"]);
    }

    #[tokio::test]
    async fn a_repeated_project_page_is_an_error_and_not_a_loop_or_a_duplicate() {
        let first = json!([{"id": "1", "key": "KAN", "name": "Kanban"}]);
        for body in [
            json!({"isLast": false, "values": first}),
            json!({"isLast": false, "total": 2, "values": first}),
            json!({"startAt": 0, "isLast": false, "values": first}),
        ] {
            let mock = JiraMock::start().await;
            mock.stub("GET", PROJECTS, Step::json(200, &body)).await;

            let error = client_for(&mock).get_projects().await.expect_err("no end");

            assert!(error.to_string().contains("did not advance"), "{error}");
            mock.assert_call_count("GET", PROJECTS, 2).await;
        }
    }

    #[tokio::test]
    async fn an_endless_project_list_runs_into_the_page_budget() {
        let mock = JiraMock::start().await;
        let pages = (0..=MAX_PROJECT_PAGES)
            .map(|page| {
                let project = json!({"id": page.to_string(), "key": "KAN", "name": "Kanban"});
                Step::json(200, &json!({"isLast": false, "values": [project]}))
            })
            .collect();
        mock.script("GET", PROJECTS, pages).await;

        let error = client_for(&mock)
            .get_projects()
            .await
            .expect_err("over budget");

        assert!(error.to_string().contains("more than"), "{error}");
        mock.assert_call_count("GET", PROJECTS, MAX_PROJECT_PAGES)
            .await;
    }

    /// The two calls a Data Center deployment is sent, which a loopback mock cannot
    /// reach through the public methods because it is not an allowlisted host.
    #[tokio::test]
    async fn a_data_center_deployment_is_asked_through_its_own_routes() {
        let mock = JiraMock::start().await;
        mock.stub(
            "GET",
            "/rest/api/2/search",
            Step::json(
                200,
                &json!({"startAt": 5, "maxResults": 10, "total": 5, "issues": []}),
            ),
        )
        .await;
        let project = json!([{"id": "1", "key": "KAN", "name": "Kanban"}]);
        mock.stub("GET", "/rest/api/2/project", Step::json(200, &project))
            .await;
        let client = client_for(&mock);

        let found = client
            .search_issues_by_offset("project = KAN", 5, 10)
            .await
            .expect("the search succeeds");
        let projects = client.list_projects_at_once().await.expect("the list");

        assert_eq!((found.start_at, found.total), (5, 5));
        assert_eq!(projects[0].key, "KAN");
        let query = mock.journal().await[0].query.clone().expect("a query");
        for parameter in ["jql=project+%3D+KAN", "startAt=5", "maxResults=10"] {
            assert!(query.contains(parameter), "{query}");
        }
    }

    #[tokio::test]
    async fn a_repeated_page_token_is_an_error_and_not_a_loop() {
        let mock = JiraMock::start().await;
        mock.stub("POST", SEARCH, page(0..0, Some("same"))).await;

        let error = client_for(&mock)
            .search_issues("project = KAN", 0, 5)
            .await
            .expect_err("no progress is possible");

        assert!(error.to_string().contains("page token"), "{error}");
        mock.assert_call_count("POST", SEARCH, 2).await;
    }

    #[tokio::test]
    async fn an_unbounded_query_is_refused_before_it_is_sent() {
        let mock = JiraMock::start().await;
        for jql in ["", "ORDER BY created DESC", "  order  by key"] {
            assert!(
                matches!(
                    client_for(&mock).search_issues(jql, 0, 1).await,
                    Err(AtlassianError::Validation { .. })
                ),
                "{jql:?}"
            );
        }
        assert_eq!(mock.journal().await.len(), 0);
    }

    #[tokio::test]
    async fn every_project_page_is_read() {
        let mock = JiraMock::start().await;
        mock.script(
            "GET",
            PROJECTS,
            vec![
                Step::json(
                    200,
                    &json!({"startAt": 0, "maxResults": 100, "total": 2, "isLast": false,
                            "values": [{"id": "1", "key": "KAN", "name": "Kanban"}]}),
                ),
                Step::json(
                    200,
                    &json!({"startAt": 1, "maxResults": 100, "total": 2, "isLast": true,
                            "values": [{"id": "2", "key": "OPS", "name": "Operations"}]}),
                ),
            ],
        )
        .await;

        let projects = client_for(&mock).get_projects().await.expect("lists");

        assert_eq!(projects.len(), 2);
        assert_eq!(projects[1].key, "OPS");
        let journal = mock.journal().await;
        assert_eq!(journal.len(), 2);
        assert!(journal[1]
            .query
            .as_deref()
            .is_some_and(|query| query.contains("startAt=1")));
    }
}
