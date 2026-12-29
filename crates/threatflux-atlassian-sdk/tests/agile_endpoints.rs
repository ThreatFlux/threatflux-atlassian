//! Every Jira Software call, against payloads shaped as Atlassian documents them.

mod common;

use common::Call;
use serde_json::{json, Value};
use threatflux_atlassian_sdk::agile::{
    BoardIssueQuery, BoardQuery, CreateBoard, CreateBoardLocation, CreateSprint, EpicColor,
    EpicQuery, OffsetQuery, RankPosition, SprintQuery, UpdateEpic, UpdateSprint, VersionQuery,
};
use threatflux_atlassian_sdk::AtlassianError;
use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

fn sprint() -> Value {
    json!({
        "id": 37,
        "self": "https://your-domain.atlassian.net/rest/agile/1.0/sprint/23",
        "state": "closed",
        "name": "sprint 1",
        "startDate": "2015-04-11T15:22:00.000+10:00",
        "endDate": "2015-04-20T01:22:00.000+10:00",
        "completeDate": "2015-04-20T11:04:00.000+10:00",
        "originBoardId": 5,
        "goal": "sprint 1 goal"
    })
}

fn epic() -> Value {
    json!({
        "id": 37,
        "key": "HSP-1",
        "self": "https://your-domain.atlassian.net/rest/agile/1.0/epic/23",
        "name": "epic 1",
        "summary": "epic 1 summary",
        "color": {"key": "color_4"},
        "done": true
    })
}

fn issues() -> Value {
    json!({
        "issues": [{
            "id": "10001",
            "key": "HSP-1",
            "self": "https://your-domain.atlassian.net/rest/agile/1.0/board/92/issue/10001",
            "fields": {"summary": "Bug report", "flagged": true},
            "changelog": {"histories": []}
        }],
        "nextPageToken": "CAEaAggC",
        "isLast": false
    })
}

#[tokio::test]
async fn boards_are_listed_read_created_and_deleted() {
    let page = Call::new("GET", "/rest/agile/1.0/board")
        .query(&[
            ("name", "my board"),
            ("type", "scrum"),
            ("projectKeyOrId", "HSP"),
            ("filterId", "10040"),
            ("includePrivate", "true"),
            ("orderBy", "-name"),
            ("expand", "admins,permissions"),
            ("startAt", "0"),
            ("maxResults", "50"),
        ])
        .reply(json!({
            "maxResults": 2, "startAt": 1, "total": 5, "isLast": false,
            "values": [
                {"id": 84, "self": "https://your-domain.atlassian.net/rest/agile/1.0/board/84",
                 "name": "scrum board", "type": "scrum"},
                {"id": 92, "self": "https://your-domain.atlassian.net/rest/agile/1.0/board/92",
                 "name": "kanban board", "type": "kanban",
                 "location": {"projectId": 10040, "projectKey": "HSP",
                              "projectTypeKey": "software"}}
            ]
        }))
        .check(|client| async move {
            let query = BoardQuery::new()
                .with_name("my board")
                .with_board_type("scrum")
                .with_project_key_or_id("HSP")
                .with_filter_id(10_040)
                .with_include_private(true)
                .with_order_by("-name")
                .with_expand(["admins", "permissions"])
                .with_start_at(0)
                .with_max_results(50);
            client.agile().list_boards(&query).await
        })
        .await;
    assert_eq!(page.next_start_at(), Some(3));
    assert_eq!(page.values[0].board_type.as_deref(), Some("scrum"));
    let location = page.values[1].location.as_ref().expect("a location");
    assert_eq!(location.project_key.as_deref(), Some("HSP"));

    let board = json!({"id": 84, "name": "scrum board", "type": "scrum"});
    let read = Call::new("GET", "/rest/agile/1.0/board/84")
        .reply(board.clone())
        .check(|client| async move { client.agile().get_board(84).await })
        .await;
    assert_eq!(read.id, 84);

    Call::new("POST", "/rest/agile/1.0/board")
        .body(json!({
            "name": "scrum board", "type": "scrum", "filterId": 10040,
            "location": {"type": "project", "projectKeyOrId": "10000"}
        }))
        .reply(board)
        .check(|client| async move {
            let request = CreateBoard::new("scrum board", "scrum", 10_040)
                .with_location(CreateBoardLocation::new("project").with_project_key_or_id("10000"));
            client.agile().create_board(&request).await
        })
        .await;

    Call::new("DELETE", "/rest/agile/1.0/board/84")
        .check(|client| async move { client.agile().delete_board(84).await })
        .await;
}

#[tokio::test]
async fn a_board_describes_its_setup() {
    let configuration = Call::new("GET", "/rest/agile/1.0/board/2/configuration")
        .reply(json!({
            "id": 2,
            "name": "scrum board",
            "self": "https://your-domain.atlassian.net/rest/agile/1.0/board/2/config",
            "filter": {"id": "1001", "self": "https://your-domain.atlassian.net/filter/1001"},
            "columnConfig": {
                "columns": [
                    {"name": "To Do", "statuses": [{"id": "1", "self": "https://your-domain.atlassian.net/status/1"}]},
                    {"name": "In progress", "min": 2, "max": 4, "statuses": [{"id": "3"}]}
                ],
                "constraintType": "issueCount"
            },
            "estimation": {"type": "field", "field": {"fieldId": "customfield_10002", "displayName": "Story Points"}},
            "ranking": {"rankCustomFieldId": 10020}
        }))
        .check(|client| async move { client.agile().get_board_configuration(2).await })
        .await;
    let columns = configuration.column_config.expect("columns").columns;
    assert_eq!(columns[1].max, Some(4));
    assert_eq!(columns[0].statuses[0].id.as_deref(), Some("1"));
    let ranking = configuration.ranking.expect("a rank field");
    assert_eq!(ranking.rank_custom_field_id, Some(10_020));

    let projects = Call::new("GET", "/rest/agile/1.0/board/2/project")
        .query(&[("startAt", "10")])
        .reply(json!({"maxResults": 10, "startAt": 10, "total": 11, "isLast": true,
                      "values": [{"id": "10000", "key": "EX", "name": "Example", "simplified": false}]}))
        .check(|client| async move {
            let query = OffsetQuery::new().with_start_at(10);
            client.agile().list_board_projects(2, &query).await
        })
        .await;
    assert_eq!(projects.values[0].key, "EX");

    let versions = Call::new("GET", "/rest/agile/1.0/board/2/version")
        .query(&[("released", "false")])
        .reply(json!({"maxResults": 50, "startAt": 0, "isLast": true,
                      "values": [{"id": 10000, "projectId": 10000, "name": "Version 1",
                                  "archived": false, "released": true,
                                  "releaseDate": "2015-04-20T01:22:00.000+10:00"}]}))
        .check(|client| async move {
            let query = VersionQuery::new().with_released(false);
            client.agile().list_board_versions(2, &query).await
        })
        .await;
    assert_eq!(versions.values[0].released, Some(true));

    let filters = Call::new("GET", "/rest/agile/1.0/board/2/quickfilter")
        .reply(json!({"maxResults": 50, "startAt": 0, "isLast": true,
                      "values": [{"id": 1, "boardId": 2, "name": "bugs", "jql": "issueType = bug",
                                  "description": "Issues that are bugs", "position": 0}]}))
        .check(|client| async move {
            client
                .agile()
                .list_quick_filters(2, &OffsetQuery::new())
                .await
        })
        .await;
    assert_eq!(filters.values[0].jql.as_deref(), Some("issueType = bug"));
}

#[tokio::test]
async fn sprints_go_through_their_whole_life() {
    let page = Call::new("GET", "/rest/agile/1.0/board/5/sprint")
        .query(&[("state", "active,future"), ("maxResults", "10")])
        .reply(json!({"maxResults": 10, "startAt": 0, "isLast": true,
                   "values": [{"id": 72, "state": "future", "name": "sprint 2"}, sprint()]}))
        .check(|client| async move {
            let query = SprintQuery::new()
                .with_state(["active", "future"])
                .with_max_results(10);
            client.agile().list_sprints(5, &query).await
        })
        .await;
    assert_eq!(page.values[0].start_date, None);
    assert_eq!(page.values[1].goal.as_deref(), Some("sprint 1 goal"));
    assert_eq!(page.next_start_at(), None);

    let read = Call::new("GET", "/rest/agile/1.0/sprint/37")
        .reply(sprint())
        .check(|client| async move { client.agile().get_sprint(37).await })
        .await;
    assert_eq!(read.origin_board_id, Some(5));

    Call::new("POST", "/rest/agile/1.0/sprint")
        .body(
            json!({"name": "sprint 1", "originBoardId": 5, "goal": "sprint 1 goal",
                     "startDate": "2015-04-11T15:22:00.000+10:00",
                     "endDate": "2015-04-20T01:22:00.000+10:00"}),
        )
        .reply(sprint())
        .check(|client| async move {
            let request = CreateSprint::new("sprint 1", 5)
                .with_goal("sprint 1 goal")
                .with_start_date("2015-04-11T15:22:00.000+10:00")
                .with_end_date("2015-04-20T01:22:00.000+10:00");
            client.agile().create_sprint(&request).await
        })
        .await;

    // Only what changes is sent, so nothing else on the sprint is cleared.
    Call::new("POST", "/rest/agile/1.0/sprint/37")
        .body(json!({"state": "closed"}))
        .reply(sprint())
        .check(|client| async move {
            let change = UpdateSprint::new().with_state("closed");
            client.agile().update_sprint(37, &change).await
        })
        .await;

    Call::new("POST", "/rest/agile/1.0/sprint/37/swap")
        .body(json!({"sprintToSwapWith": 3}))
        .check(|client| async move { client.agile().swap_sprints(37, 3).await })
        .await;
    Call::new("DELETE", "/rest/agile/1.0/sprint/37")
        .check(|client| async move { client.agile().delete_sprint(37).await })
        .await;
}

#[tokio::test]
async fn epics_are_listed_read_changed_and_ranked() {
    let page = Call::new("GET", "/rest/agile/1.0/board/5/epic")
        .query(&[("done", "false")])
        .reply(json!({"maxResults": 50, "startAt": 0, "isLast": true, "values": [epic()]}))
        .check(|client| async move {
            let query = EpicQuery::new().with_done(false);
            client.agile().list_board_epics(5, &query).await
        })
        .await;
    assert_eq!(page.values[0].name.as_deref(), Some("epic 1"));

    let read = Call::new("GET", "/rest/agile/1.0/epic/HSP-1")
        .reply(epic())
        .check(|client| async move { client.agile().get_epic("HSP-1").await })
        .await;
    assert_eq!(
        read.color.and_then(|color| color.key).as_deref(),
        Some("color_4")
    );

    Call::new("POST", "/rest/agile/1.0/epic/HSP-1")
        .body(json!({"color": {"key": "color_6"}, "done": true}))
        .reply(epic())
        .check(|client| async move {
            let mut color = EpicColor::default();
            color.key = Some("color_6".to_string());
            let change = UpdateEpic::new().with_color(color).with_done(true);
            client.agile().update_epic("HSP-1", &change).await
        })
        .await;

    Call::new("PUT", "/rest/agile/1.0/epic/HSP-1/rank")
        .body(json!({"rankBeforeEpic": "10000"}))
        .check(|client| async move {
            let position = RankPosition::Before("10000".to_string());
            client.agile().rank_epic("HSP-1", &position).await
        })
        .await;
}

/// The eight lists Atlassian moves off `/rest/agile/1.0` on 30 January 2027.
#[tokio::test]
async fn issue_lists_use_the_routes_that_page_by_token() {
    macro_rules! list {
        ($path:literal, $method:ident($($argument:expr),*)) => {
            let page = Call::new("GET", $path)
                .query(&[
                    ("jql", "labels = red"),
                    ("validateQuery", "true"),
                    ("fields", "summary,flagged"),
                    ("expand", "changelog"),
                    ("reconcileIssues", "10001"),
                    ("reconcileIssues", "10002"),
                    ("nextPageToken", "CAEaAggB"),
                    ("maxResults", "25"),
                ])
                .reply(issues())
                .check(|client| async move {
                    let query = BoardIssueQuery::new()
                        .with_jql("labels = red")
                        .with_validate_query(true)
                        .with_fields(["summary", "flagged"])
                        .with_expand(["changelog"])
                        .with_reconcile_issues([10_001, 10_002])
                        .with_next_page_token("CAEaAggB")
                        .with_max_results(25);
                    client.agile().$method($($argument,)* &query).await
                })
                .await;
            assert_eq!(page.issues[0].key, "HSP-1");
            assert_eq!(page.issues[0].fields.summary.as_deref(), Some("Bug report"));
            assert!(page.issues[0].other.contains_key("changelog"));
            assert_eq!(page.next_page_token.as_deref(), Some("CAEaAggC"));
        };
    }

    list!("/rest/software/1.0/board/92/issue", list_board_issues(92));
    list!(
        "/rest/software/1.0/board/92/backlog",
        list_backlog_issues(92)
    );
    list!(
        "/rest/software/1.0/board/92/sprint/37/issue",
        list_board_sprint_issues(92, 37)
    );
    list!(
        "/rest/software/1.0/board/92/epic/10001/issue",
        list_board_epic_issues(92, 10_001)
    );
    list!(
        "/rest/software/1.0/board/92/epic/none/issue",
        list_board_issues_without_epic(92)
    );
    list!("/rest/software/1.0/sprint/37/issue", list_sprint_issues(37));
    list!(
        "/rest/software/1.0/epic/HSP-1/issue",
        list_epic_issues("HSP-1")
    );
    list!(
        "/rest/software/1.0/epic/none/issue",
        list_issues_without_epic()
    );
}

#[tokio::test]
async fn issues_are_counted_without_reading_them() {
    let count = Call::new("GET", "/rest/software/1.0/board/92/issue/approximate-count")
        .query(&[("jql", "status = Done")])
        .reply(json!({"count": 153}))
        .check(|client| async move {
            client
                .agile()
                .count_board_issues(92, Some("status = Done"))
                .await
        })
        .await;
    assert_eq!(count.count, 153);

    Call::new(
        "GET",
        "/rest/software/1.0/board/92/backlog/approximate-count",
    )
    .reply(json!({"count": 0}))
    .check(|client| async move { client.agile().count_backlog_issues(92, None).await })
    .await;
}

#[tokio::test]
async fn issues_move_between_sprints_epics_and_the_backlog() {
    let two = json!({"issues": ["PR-1", "10001"]});

    Call::new("POST", "/rest/agile/1.0/sprint/37/issue")
        .body(json!({"issues": ["PR-1", "10001"], "rankBeforeIssue": "PR-4"}))
        .check(|client| async move {
            let position = RankPosition::Before("PR-4".to_string());
            client
                .agile()
                .move_issues_to_sprint(37, &["PR-1", "10001"], Some(&position))
                .await
        })
        .await;
    Call::new("POST", "/rest/agile/1.0/backlog/issue")
        .body(two.clone())
        .check(|client| async move {
            client
                .agile()
                .move_issues_to_backlog(&["PR-1", "10001"])
                .await
        })
        .await;
    Call::new("POST", "/rest/agile/1.0/epic/HSP-1/issue")
        .body(two.clone())
        .check(|client| async move {
            client
                .agile()
                .move_issues_to_epic("HSP-1", &["PR-1", "10001"])
                .await
        })
        .await;
    Call::new("POST", "/rest/agile/1.0/epic/none/issue")
        .body(two)
        .check(|client| async move {
            client
                .agile()
                .remove_issues_from_epic(&["PR-1", "10001"])
                .await
        })
        .await;
    let ranked = Call::new("PUT", "/rest/agile/1.0/issue/rank")
        .body(json!({"issues": ["PR-1", "10001"], "rankAfterIssue": "PR-4"}))
        .check(|client| async move {
            let position = RankPosition::After("PR-4".to_string());
            client
                .agile()
                .rank_issues(&["PR-1", "10001"], &position)
                .await
        })
        .await;
    assert_eq!(ranked.refused().count(), 0);
}

#[tokio::test]
async fn a_partly_refused_rank_names_the_issues() {
    let mock = JiraMock::start().await;
    let reply = json!({"entries": [
        {"issueId": 10000, "issueKey": "PR-1", "status": 200},
        {"issueId": 10001, "issueKey": "PR-2", "status": 403,
         "errors": ["JIRA Agile cannot execute the rank operation at this time."]}
    ]});
    mock.stub("PUT", "/rest/agile/1.0/issue/rank", Step::json(207, &reply))
        .await;
    let position = RankPosition::After("PR-4".to_string());
    let outcome = common::client_for(&mock)
        .agile()
        .rank_issues(&["PR-1", "PR-2"], &position)
        .await
        .expect("a readable outcome");

    let refused: Vec<_> = outcome.refused().collect();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].issue_key.as_deref(), Some("PR-2"));
    assert_eq!(refused[0].errors.len(), 1);
}

#[tokio::test]
async fn a_move_of_no_issues_or_too_many_is_refused_before_it_is_sent() {
    let mock = JiraMock::start().await;
    let client = common::client_for(&mock);
    let keys: Vec<String> = (0..51).map(|number| format!("PR-{number}")).collect();
    let too_many: Vec<&str> = keys.iter().map(String::as_str).collect();

    for issues in [&[][..], &too_many[..]] {
        let error = client
            .agile()
            .move_issues_to_backlog(issues)
            .await
            .expect_err("out of range");
        assert!(
            matches!(error, AtlassianError::Validation { .. }),
            "{error}"
        );
    }
    assert!(mock.journal().await.is_empty());
}

#[tokio::test]
async fn an_estimate_is_read_and_set_for_one_board() {
    let estimate = Call::new("GET", "/rest/agile/1.0/issue/HSP-1/estimation")
        .query(&[("boardId", "92")])
        .reply(json!({"fieldId": "customfield_12532", "value": 8.0}))
        .check(|client| async move { client.agile().get_estimation("HSP-1", 92).await })
        .await;
    assert_eq!(estimate.value, Some(json!(8.0)));

    Call::new("PUT", "/rest/agile/1.0/issue/HSP-1/estimation")
        .query(&[("boardId", "92")])
        .body(json!({"value": "8.0"}))
        .reply(json!({"fieldId": "customfield_12532", "value": 8.0}))
        .check(|client| async move { client.agile().set_estimation("HSP-1", 92, "8.0").await })
        .await;
}
