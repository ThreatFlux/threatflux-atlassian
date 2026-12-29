//! Jira Software: boards, sprints, epics and backlogs.
//!
//! Reached through [`AtlassianClient::agile`](crate::AtlassianClient::agile).
//!
//! ```rust,no_run
//! use threatflux_atlassian_sdk::agile::{BoardIssueQuery, BoardQuery, SprintQuery};
//! use threatflux_atlassian_sdk::AtlassianClient;
//!
//! # async fn example() -> threatflux_atlassian_sdk::Result<()> {
//! let client = AtlassianClient::from_env()?;
//! let agile = client.agile();
//!
//! let boards = agile
//!     .list_boards(&BoardQuery::new().with_project_key_or_id("KAN").with_board_type("scrum"))
//!     .await?;
//! for board in &boards.values {
//!     let active = SprintQuery::new().with_state(["active"]);
//!     for sprint in agile.list_sprints(board.id, &active).await?.values {
//!         let mut query = BoardIssueQuery::new().with_fields(["summary", "status"]);
//!         loop {
//!             let page = agile.list_sprint_issues(sprint.id, &query).await?;
//!             for issue in &page.issues {
//!                 println!("{}", issue.key);
//!             }
//!             let Some(token) = page.next_page_token else {
//!                 break;
//!             };
//!             query = query.with_next_page_token(token);
//!         }
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Two base paths
//!
//! Lists of issues are read from `/rest/software/1.0`, and everything else from
//! `/rest/agile/1.0`. Atlassian has deprecated the eight issue lists under
//! `/rest/agile/1.0` and turns them off on 30 January 2027; their replacements page
//! by token instead of by offset.
//!
//! These are Jira Cloud routes. A Data Center deployment has the `/rest/agile/1.0`
//! half only, so issue lists there go through JQL such as `sprint = 12`.

mod model;

pub use model::{
    Board, BoardConfiguration, BoardIssuePage, BoardIssueQuery, BoardLocation, BoardProject,
    BoardQuery, BoardVersion, Column, ColumnConfig, CreateBoard, CreateBoardLocation, CreateSprint,
    Epic, EpicColor, EpicQuery, Estimation, EstimationField, IssueCount, IssueEstimation,
    OffsetQuery, QuickFilter, RankOutcome, RankedIssue, Ranking, Reference, Sprint, SprintQuery,
    SubQuery, UpdateEpic, UpdateSprint, VersionQuery,
};

use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

use crate::client::{Idempotency, Transport, TransportRequest};
use crate::error::{AtlassianError, Result};
use crate::rest::{read_accepted, OffsetPage};

/// The most issues Jira moves or ranks in one call.
pub const MAX_ISSUES_PER_MOVE: usize = 50;

/// Where to put issues relative to another one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RankPosition {
    /// Directly before this issue or epic.
    Before(String),
    /// Directly after this issue or epic.
    After(String),
}

/// The body that names `issues` and, where given, their new place.
fn move_body(issues: &[&str], position: Option<&RankPosition>) -> Result<Value> {
    if issues.is_empty() || issues.len() > MAX_ISSUES_PER_MOVE {
        return Err(AtlassianError::validation(format!(
            "Jira moves between 1 and {MAX_ISSUES_PER_MOVE} issues per call, not {}",
            issues.len()
        )));
    }
    let mut body = json!({ "issues": issues });
    match position {
        Some(RankPosition::Before(issue)) => body["rankBeforeIssue"] = json!(issue),
        Some(RankPosition::After(issue)) => body["rankAfterIssue"] = json!(issue),
        None => {}
    }
    Ok(body)
}

/// The Jira Software endpoints, borrowed from an
/// [`AtlassianClient`](crate::AtlassianClient).
#[derive(Debug, Clone, Copy)]
pub struct JiraSoftware<'a> {
    transport: &'a Transport,
}

impl<'a> JiraSoftware<'a> {
    /// Borrows `transport` for the duration of a call.
    pub(crate) const fn new(transport: &'a Transport) -> Self {
        Self { transport }
    }

    /// Lists boards the caller can see. `GET /rest/agile/1.0/board`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_boards(&self, options: &BoardQuery) -> Result<OffsetPage<Board>> {
        let query = options.pairs();
        let segments = ["rest", "agile", "1.0", "board"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a board. `GET /rest/agile/1.0/board/{board_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_board(&self, board_id: u64) -> Result<Board> {
        let board_id = board_id.to_string();
        let segments = ["rest", "agile", "1.0", "board", board_id.as_str()];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Creates a board. `POST /rest/agile/1.0/board`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_board(&self, board: &CreateBoard) -> Result<Board> {
        let body = serde_json::to_value(board)?;
        let segments = ["rest", "agile", "1.0", "board"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Deletes a board. Its issues stay. `DELETE /rest/agile/1.0/board/{board_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_board(&self, board_id: u64) -> Result<()> {
        let board_id = board_id.to_string();
        let segments = ["rest", "agile", "1.0", "board", board_id.as_str()];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads a board's filter, columns, estimation and ranking. `GET
    /// /rest/agile/1.0/board/{board_id}/configuration`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_board_configuration(&self, board_id: u64) -> Result<BoardConfiguration> {
        let board_id = board_id.to_string();
        let segments = [
            "rest",
            "agile",
            "1.0",
            "board",
            board_id.as_str(),
            "configuration",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the projects on a board. `GET /rest/agile/1.0/board/{board_id}/project`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_board_projects(
        &self,
        board_id: u64,
        options: &OffsetQuery,
    ) -> Result<OffsetPage<BoardProject>> {
        let board_id = board_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "agile",
            "1.0",
            "board",
            board_id.as_str(),
            "project",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the versions of the projects on a board. `GET
    /// /rest/agile/1.0/board/{board_id}/version`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_board_versions(
        &self,
        board_id: u64,
        options: &VersionQuery,
    ) -> Result<OffsetPage<BoardVersion>> {
        let board_id = board_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "agile",
            "1.0",
            "board",
            board_id.as_str(),
            "version",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists a board's quick filters. `GET
    /// /rest/agile/1.0/board/{board_id}/quickfilter`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_quick_filters(
        &self,
        board_id: u64,
        options: &OffsetQuery,
    ) -> Result<OffsetPage<QuickFilter>> {
        let board_id = board_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "agile",
            "1.0",
            "board",
            board_id.as_str(),
            "quickfilter",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the epics on a board. `GET /rest/agile/1.0/board/{board_id}/epic`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_board_epics(
        &self,
        board_id: u64,
        options: &EpicQuery,
    ) -> Result<OffsetPage<Epic>> {
        let board_id = board_id.to_string();
        let query = options.pairs();
        let segments = ["rest", "agile", "1.0", "board", board_id.as_str(), "epic"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists a board's sprints. `GET /rest/agile/1.0/board/{board_id}/sprint`.
    ///
    /// Jira refuses the call for a board that has no sprints, such as a Kanban board.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_sprints(
        &self,
        board_id: u64,
        options: &SprintQuery,
    ) -> Result<OffsetPage<Sprint>> {
        let board_id = board_id.to_string();
        let query = options.pairs();
        let segments = ["rest", "agile", "1.0", "board", board_id.as_str(), "sprint"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads one page of the issues on a board. `GET
    /// /rest/software/1.0/board/{board_id}/issue`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_board_issues(
        &self,
        board_id: u64,
        options: &BoardIssueQuery,
    ) -> Result<BoardIssuePage> {
        let board_id = board_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "software",
            "1.0",
            "board",
            board_id.as_str(),
            "issue",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads one page of the issues in a board's backlog. `GET
    /// /rest/software/1.0/board/{board_id}/backlog`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_backlog_issues(
        &self,
        board_id: u64,
        options: &BoardIssueQuery,
    ) -> Result<BoardIssuePage> {
        let board_id = board_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "software",
            "1.0",
            "board",
            board_id.as_str(),
            "backlog",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads one page of the issues that are in a sprint and on a board. `GET
    /// /rest/software/1.0/board/{board_id}/sprint/{sprint_id}/issue`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_board_sprint_issues(
        &self,
        board_id: u64,
        sprint_id: u64,
        options: &BoardIssueQuery,
    ) -> Result<BoardIssuePage> {
        let board_id = board_id.to_string();
        let sprint_id = sprint_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "software",
            "1.0",
            "board",
            board_id.as_str(),
            "sprint",
            sprint_id.as_str(),
            "issue",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads one page of the issues that are in an epic and on a board. `GET
    /// /rest/software/1.0/board/{board_id}/epic/{epic_id}/issue`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_board_epic_issues(
        &self,
        board_id: u64,
        epic_id: u64,
        options: &BoardIssueQuery,
    ) -> Result<BoardIssuePage> {
        let board_id = board_id.to_string();
        let epic_id = epic_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "software",
            "1.0",
            "board",
            board_id.as_str(),
            "epic",
            epic_id.as_str(),
            "issue",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads one page of the issues on a board that are in no epic. `GET
    /// /rest/software/1.0/board/{board_id}/epic/none/issue`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_board_issues_without_epic(
        &self,
        board_id: u64,
        options: &BoardIssueQuery,
    ) -> Result<BoardIssuePage> {
        let board_id = board_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "software",
            "1.0",
            "board",
            board_id.as_str(),
            "epic",
            "none",
            "issue",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Estimates how many issues are on a board. `GET
    /// /rest/software/1.0/board/{board_id}/issue/approximate-count`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn count_board_issues(&self, board_id: u64, jql: Option<&str>) -> Result<IssueCount> {
        let board_id = board_id.to_string();
        let query = jql.map(|jql| ("jql", jql)).into_iter().collect::<Vec<_>>();
        let segments = [
            "rest",
            "software",
            "1.0",
            "board",
            board_id.as_str(),
            "issue",
            "approximate-count",
        ];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Estimates how many issues are in a board's backlog. `GET
    /// /rest/software/1.0/board/{board_id}/backlog/approximate-count`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn count_backlog_issues(
        &self,
        board_id: u64,
        jql: Option<&str>,
    ) -> Result<IssueCount> {
        let board_id = board_id.to_string();
        let query = jql.map(|jql| ("jql", jql)).into_iter().collect::<Vec<_>>();
        let segments = [
            "rest",
            "software",
            "1.0",
            "board",
            board_id.as_str(),
            "backlog",
            "approximate-count",
        ];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Reads a sprint. `GET /rest/agile/1.0/sprint/{sprint_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_sprint(&self, sprint_id: u64) -> Result<Sprint> {
        let sprint_id = sprint_id.to_string();
        let segments = ["rest", "agile", "1.0", "sprint", sprint_id.as_str()];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Creates a sprint. `POST /rest/agile/1.0/sprint`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_sprint(&self, sprint: &CreateSprint) -> Result<Sprint> {
        let body = serde_json::to_value(sprint)?;
        let segments = ["rest", "agile", "1.0", "sprint"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Changes a sprint, leaving what the request does not set as it is. `POST
    /// /rest/agile/1.0/sprint/{sprint_id}`.
    ///
    /// Setting [`state`](UpdateSprint::state) is how a sprint is started and completed.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_sprint(&self, sprint_id: u64, sprint: &UpdateSprint) -> Result<Sprint> {
        let sprint_id = sprint_id.to_string();
        let body = serde_json::to_value(sprint)?;
        let segments = ["rest", "agile", "1.0", "sprint", sprint_id.as_str()];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Deletes a sprint. Its open issues go to the backlog. `DELETE
    /// /rest/agile/1.0/sprint/{sprint_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_sprint(&self, sprint_id: u64) -> Result<()> {
        let sprint_id = sprint_id.to_string();
        let segments = ["rest", "agile", "1.0", "sprint", sprint_id.as_str()];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Swaps the position of two sprints in the backlog. `POST
    /// /rest/agile/1.0/sprint/{sprint_id}/swap`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn swap_sprints(&self, sprint_id: u64, other_sprint_id: u64) -> Result<()> {
        let sprint_id = sprint_id.to_string();
        let body = json!({ "sprintToSwapWith": other_sprint_id });
        let segments = ["rest", "agile", "1.0", "sprint", sprint_id.as_str(), "swap"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads one page of the issues in a sprint. `GET
    /// /rest/software/1.0/sprint/{sprint_id}/issue`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_sprint_issues(
        &self,
        sprint_id: u64,
        options: &BoardIssueQuery,
    ) -> Result<BoardIssuePage> {
        let sprint_id = sprint_id.to_string();
        let query = options.pairs();
        let segments = [
            "rest",
            "software",
            "1.0",
            "sprint",
            sprint_id.as_str(),
            "issue",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Moves up to [`MAX_ISSUES_PER_MOVE`] issues to a sprint, ranking them if a
    /// position is given. `POST /rest/agile/1.0/sprint/{sprint_id}/issue`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn move_issues_to_sprint(
        &self,
        sprint_id: u64,
        issues: &[&str],
        position: Option<&RankPosition>,
    ) -> Result<()> {
        let sprint_id = sprint_id.to_string();
        let body = move_body(issues, position)?;
        let segments = [
            "rest",
            "agile",
            "1.0",
            "sprint",
            sprint_id.as_str(),
            "issue",
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Moves up to [`MAX_ISSUES_PER_MOVE`] issues out of their sprint and into the
    /// backlog. `POST /rest/agile/1.0/backlog/issue`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn move_issues_to_backlog(&self, issues: &[&str]) -> Result<()> {
        let body = move_body(issues, None)?;
        let segments = ["rest", "agile", "1.0", "backlog", "issue"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Ranks up to [`MAX_ISSUES_PER_MOVE`] issues before or after another one. `PUT
    /// /rest/agile/1.0/issue/rank`.
    ///
    /// Jira can rank some of the issues and refuse others, and that is not an error here:
    /// see [`RankOutcome::refused`].
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn rank_issues(
        &self,
        issues: &[&str],
        position: &RankPosition,
    ) -> Result<RankOutcome> {
        let body = move_body(issues, Some(position))?;
        let segments = ["rest", "agile", "1.0", "issue", "rank"];
        let request = TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body);
        let response = self.transport.send(request).await?;
        if response.status() == StatusCode::MULTI_STATUS {
            read_accepted(response).await
        } else {
            Ok(RankOutcome::default())
        }
    }

    /// Reads an epic. `GET /rest/agile/1.0/epic/{epic}`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_epic(&self, epic: &str) -> Result<Epic> {
        let segments = ["rest", "agile", "1.0", "epic", epic];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Changes an epic, leaving what the request does not set as it is. `POST
    /// /rest/agile/1.0/epic/{epic}`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_epic(&self, epic: &str, change: &UpdateEpic) -> Result<Epic> {
        let body = serde_json::to_value(change)?;
        let segments = ["rest", "agile", "1.0", "epic", epic];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Ranks an epic before or after another one. `PUT
    /// /rest/agile/1.0/epic/{epic}/rank`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn rank_epic(&self, epic: &str, position: &RankPosition) -> Result<()> {
        let body = match position {
            RankPosition::Before(other) => json!({ "rankBeforeEpic": other }),
            RankPosition::After(other) => json!({ "rankAfterEpic": other }),
        };
        let segments = ["rest", "agile", "1.0", "epic", epic, "rank"];
        self.transport
            .apply(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Reads one page of the issues in an epic. `GET
    /// /rest/software/1.0/epic/{epic}/issue`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_epic_issues(
        &self,
        epic: &str,
        options: &BoardIssueQuery,
    ) -> Result<BoardIssuePage> {
        let query = options.pairs();
        let segments = ["rest", "software", "1.0", "epic", epic, "issue"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads one page of the issues that are in no epic. `GET
    /// /rest/software/1.0/epic/none/issue`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_issues_without_epic(
        &self,
        options: &BoardIssueQuery,
    ) -> Result<BoardIssuePage> {
        let query = options.pairs();
        let segments = ["rest", "software", "1.0", "epic", "none", "issue"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Moves up to [`MAX_ISSUES_PER_MOVE`] issues to an epic. `POST
    /// /rest/agile/1.0/epic/{epic}/issue`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn move_issues_to_epic(&self, epic: &str, issues: &[&str]) -> Result<()> {
        let body = move_body(issues, None)?;
        let segments = ["rest", "agile", "1.0", "epic", epic, "issue"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Takes up to [`MAX_ISSUES_PER_MOVE`] issues out of their epic. `POST
    /// /rest/agile/1.0/epic/none/issue`.
    ///
    /// For epics of company-managed projects. In a team-managed one an epic is an
    /// ordinary parent: use the JQL field `parent` and the issue calls instead.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the number of issues is out of range, before anything is sent. Otherwise whatever the transport returns.
    pub async fn remove_issues_from_epic(&self, issues: &[&str]) -> Result<()> {
        let body = move_body(issues, None)?;
        let segments = ["rest", "agile", "1.0", "epic", "none", "issue"];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads an issue's estimate on a board. `GET
    /// /rest/agile/1.0/issue/{issue}/estimation`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_estimation(&self, issue: &str, board_id: u64) -> Result<IssueEstimation> {
        let query = [("boardId", board_id.to_string())];
        let segments = ["rest", "agile", "1.0", "issue", issue, "estimation"];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Sets an issue's estimate on a board. `PUT
    /// /rest/agile/1.0/issue/{issue}/estimation`.
    ///
    /// The board decides which field is written. A time-tracking board takes text such
    /// as `4h`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn set_estimation(
        &self,
        issue: &str,
        board_id: u64,
        value: &str,
    ) -> Result<IssueEstimation> {
        let query = [("boardId", board_id.to_string())];
        let body = json!({ "value": value });
        let segments = ["rest", "agile", "1.0", "issue", issue, "estimation"];
        self.transport
            .store(
                TransportRequest::new(Method::PUT, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }
}
