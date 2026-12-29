//! The v3 calls beyond create, read and update, against payloads shaped as
//! Atlassian documents them.

mod common;

use common::{client_for, Call};
use serde_json::{json, Value};
use threatflux_atlassian_sdk::adf::{AdfDocument, RichText};
use threatflux_atlassian_sdk::agile::BoardIssueQuery;
use threatflux_atlassian_sdk::search::ProjectSearchQuery;
use threatflux_atlassian_sdk::v3::{
    BulkTransitionQuery, CreateComponent, CreateProject, CreateVersion, DeleteVersion, EditOptions,
    FetchChangelogs, FetchIssues, LinkIssues, Notification, Recipients, RemoteLinkRequest,
    RemoteObject, SaveFilter, TransitionRequest, UpdateComponent, UpdateProject, UpdateVersion,
    UserQuery, V3AddCommentRequest, V3ComponentQuery, V3CreateIssueFields, V3FieldQuery,
    V3FilterQuery, V3GetCommentsOptions, V3IssueRef, V3LinkType, V3NamedRef, V3ProjectQuery,
    V3ProjectRef, V3UpdateIssueRequest, V3User, V3VersionQuery, V3Visibility, WebhookDetails,
    WorklogOptions, WorklogQuery, WorklogRequest,
};
use threatflux_atlassian_sdk::{ApiRequest, AtlassianError};
use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

fn adf(text: &str) -> Value {
    json!({"type": "doc", "version": 1,
           "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]})
}

fn mia() -> Value {
    json!({
        "accountId": "5b10a2844c20165700ede21g",
        "active": false,
        "displayName": "Mia Krystof",
        "self": "https://your-domain.atlassian.net/rest/api/3/user?accountId=5b10a2844c20165700ede21g"
    })
}

#[tokio::test]
async fn an_issue_is_deleted_assigned_and_edited_quietly() {
    Call::new("DELETE", "/rest/api/3/issue/ED-1")
        .query(&[("deleteSubtasks", "true")])
        .check(|client| async move { client.v3().delete_issue("ED-1", true).await })
        .await;

    for (account, body) in [
        (
            Some("5b10ac8d82e05b22cc7d4ef5"),
            json!({"accountId": "5b10ac8d82e05b22cc7d4ef5"}),
        ),
        (None, json!({"accountId": null})),
    ] {
        Call::new("PUT", "/rest/api/3/issue/ED-1/assignee")
            .body(body)
            .check(|client| async move { client.v3().assign_issue("ED-1", account).await })
            .await;
    }

    Call::new("PUT", "/rest/api/3/issue/ED-1")
        .query(&[("notifyUsers", "false")])
        .body(json!({"fields": {"summary": "Quiet"}}))
        .check(|client| async move {
            let request = V3UpdateIssueRequest::new().with_field("summary", "Quiet");
            let options = EditOptions::new().with_notify_users(false);
            client
                .v3()
                .update_issue_with("ED-1", &request, &options)
                .await
        })
        .await;
}

#[tokio::test]
async fn a_create_screen_says_what_it_requires() {
    let types = Call::new("GET", "/rest/api/3/issue/createmeta/ED/issuetypes")
        .query(&[("startAt", "0")])
        .reply(json!({
            "issueTypes": [{"id": "1", "name": "Bug", "description": "An error in the code",
                            "iconUrl": "https://your-domain.atlassian.net/bug.png",
                            "self": "https://your-domain.atlassian.net/rest/api/3/issueType/1",
                            "subtask": false}],
            "maxResults": 1, "startAt": 0, "total": 3
        }))
        .check(|client| async move { client.v3().list_create_issue_types("ED", 0).await })
        .await;
    assert_eq!(types.issue_types[0].id, "1");
    assert_eq!(types.next_start_at(), Some(1));

    let fields = Call::new("GET", "/rest/api/3/issue/createmeta/ED/issuetypes/1")
        .query(&[("startAt", "0")])
        .reply(json!({
            "fields": [{"fieldId": "assignee", "hasDefaultValue": false, "key": "assignee",
                        "name": "Assignee", "operations": ["set"], "required": true,
                        "schema": {"type": "user", "system": "assignee"}}],
            "maxResults": 1, "startAt": 0, "total": 1
        }))
        .check(|client| async move { client.v3().list_create_fields("ED", "1", 0).await })
        .await;
    assert_eq!(fields.fields[0].required, Some(true));
    assert_eq!(fields.next_start_at(), None);

    let edit = Call::new("GET", "/rest/api/3/issue/ED-1/editmeta")
        .reply(json!({"fields": {"summary": {
            "allowedValues": ["red", "blue"], "defaultValue": "red", "hasDefaultValue": false,
            "key": "field_key", "name": "My Multi Select", "operations": ["set", "add"],
            "required": false,
            "schema": {"custom": "com.atlassian.jira.plugin.system.customfieldtypes:multiselect",
                       "customId": 10001, "items": "option", "type": "array"}
        }}}))
        .check(|client| async move { client.v3().get_edit_meta("ED-1").await })
        .await;
    let schema = edit.fields["summary"].schema.as_ref().expect("a schema");
    assert_eq!(schema.custom_id, Some(10_001));
}

#[tokio::test]
async fn a_bulk_create_reports_what_worked_and_what_did_not() {
    let created = Call::new("POST", "/rest/api/3/issue/bulk")
        .body(json!({"issueUpdates": [
            {"fields": {"project": {"key": "ED"}, "summary": "One", "issuetype": {"id": "10000"},
                        "description": adf("first")}},
            {"fields": {"project": {"key": "ED"}, "summary": "Two", "issuetype": {"id": "10000"}}}
        ]}))
        .reply(json!({
            "issues": [{"id": "10000", "key": "ED-24",
                        "self": "https://your-domain.atlassian.net/rest/api/3/issue/10000"}],
            "errors": [{"status": 400, "failedElementNumber": 1,
                        "elementErrors": {"errorMessages": [],
                                          "errors": {"summary": "Summary is taken"}}}]
        }))
        .check(|client| async move {
            let fields = |summary: &str| {
                V3CreateIssueFields::new(
                    V3ProjectRef::by_key("ED"),
                    summary,
                    V3NamedRef::by_id("10000"),
                )
            };
            let requests = vec![
                fields("One").with_description("first").into(),
                fields("Two").into(),
            ];
            client.v3().create_issues(requests).await
        })
        .await;
    assert_eq!(created.issues[0].key, "ED-24");
    let failure = &created.errors[0];
    assert_eq!(failure.failed_element_number, Some(1));
    let reasons = failure.element_errors.as_ref().expect("reasons");
    assert_eq!(reasons.errors["summary"], "Summary is taken");
}

#[tokio::test]
async fn issues_and_histories_are_read_in_bulk() {
    let fetched = Call::new("POST", "/rest/api/3/issue/bulkfetch")
        .body(
            json!({"issueIdsOrKeys": ["EX-1", "10005"], "fields": ["summary"],
                     "expand": ["names"], "properties": ["origin"]}),
        )
        .reply(json!({
            "expand": "renderedFields,names,schema",
            "issues": [{"id": "10002", "key": "EX-1", "fields": {"summary": "Test issue"}}],
            "issueErrors": [{"id": "10005", "errorMessage": "Issue does not exist"}]
        }))
        .check(|client| async move {
            let request = FetchIssues::new(["EX-1", "10005"])
                .with_fields(["summary"])
                .with_expand(["names"])
                .with_properties(["origin"]);
            client.v3().fetch_issues(&request).await
        })
        .await;
    assert_eq!(fetched.issues[0].key, "EX-1");
    assert_eq!(fetched.issue_errors[0].id.as_deref(), Some("10005"));

    let entry = json!({
        "id": "10001", "author": mia(), "created": "1970-01-18T06:27:50.429+0000",
        "items": [{"field": "fields", "fieldId": "fieldId", "fieldtype": "jira",
                   "from": null, "fromString": "", "to": null, "toString": "label-1"}]
    });
    let page = Call::new("GET", "/rest/api/3/issue/EX-1/changelog")
        .query(&[("startAt", "0"), ("maxResults", "2")])
        .reply(
            json!({"isLast": false, "maxResults": 2, "startAt": 0, "total": 5,
                      "values": [entry]}),
        )
        .check(|client| async move { client.v3().list_changelogs("EX-1", 0, 2).await })
        .await;
    assert_eq!(page.values[0].items[0].to_text.as_deref(), Some("label-1"));
    assert_eq!(page.next_start_at(), Some(1));

    let bulk = Call::new("POST", "/rest/api/3/changelog/bulkfetch")
        .body(json!({"issueIdsOrKeys": ["EX-1"], "fieldIds": ["assignee"], "maxResults": 1000}))
        .reply(json!({
            "issueChangeLogs": [{"issueId": "10100", "changeHistories": [
                {"id": "10001", "author": mia(), "created": 1_492_070_429,
                 "items": [{"field": "fields", "fieldId": "assignee", "fromString": "old summary",
                            "toString": "new summary"}]}]}],
            "nextPageToken": "UxAQBFRF"
        }))
        .check(|client| async move {
            let request = FetchChangelogs::new(["EX-1"])
                .with_field_ids(["assignee"])
                .with_max_results(1_000);
            client.v3().fetch_changelogs(&request).await
        })
        .await;
    let history = &bulk.issue_change_logs[0].change_histories[0];
    assert_eq!(history.created, Some(json!(1_492_070_429)));
    assert_eq!(bulk.next_page_token.as_deref(), Some("UxAQBFRF"));
}

#[tokio::test]
async fn a_bulk_read_is_retried_and_a_bulk_create_is_not() {
    let mock = JiraMock::start().await;
    for path in ["/rest/api/3/issue/bulkfetch", "/rest/api/3/issue/bulk"] {
        let steps = vec![
            Step::json(503, &json!({})).header("Retry-After", "0"),
            Step::json(200, &json!({"issues": []})),
        ];
        mock.script("POST", path, steps).await;
    }
    let client = client_for(&mock);

    let read = client.v3().fetch_issues(&FetchIssues::new(["EX-1"])).await;
    assert!(read.is_ok());
    mock.assert_call_count("POST", "/rest/api/3/issue/bulkfetch", 2)
        .await;

    let fields = V3CreateIssueFields::new(
        V3ProjectRef::by_key("ED"),
        "One",
        V3NamedRef::by_name("Task"),
    );
    let created = client.v3().create_issues(vec![fields.into()]).await;
    assert!(created.is_err());
    mock.assert_call_count("POST", "/rest/api/3/issue/bulk", 1)
        .await;
}

#[tokio::test]
async fn issues_are_archived_and_brought_back() {
    let reply = json!({
        "numberOfIssuesUpdated": 1,
        "errors": {"issueIsSubtask": {"count": 1, "issueIdsOrKeys": ["ED-2"],
                                      "message": "Issue is subtask."}}
    });
    let body = json!({"issueIdsOrKeys": ["ED-1", "ED-2"]});
    let archived = Call::new("PUT", "/rest/api/3/issue/archive")
        .body(body.clone())
        .reply(reply.clone())
        .check(|client| async move { client.v3().archive_issues(&["ED-1", "ED-2"]).await })
        .await;
    assert_eq!(archived.number_of_issues_updated, Some(1));
    assert_eq!(archived.errors["issueIsSubtask"]["count"], 1);

    Call::new("PUT", "/rest/api/3/issue/unarchive")
        .body(body)
        .reply(reply)
        .check(|client| async move { client.v3().unarchive_issues(&["ED-1", "ED-2"]).await })
        .await;
}

#[tokio::test]
async fn a_transition_carries_fields_and_a_validated_comment() {
    let transitions = Call::new("GET", "/rest/api/3/issue/ED-1/transitions")
        .query(&[("expand", "transitions.fields")])
        .reply(json!({"transitions": [{
            "id": "5", "name": "Resolve", "hasScreen": true, "isGlobal": false, "isInitial": false,
            "isConditional": false,
            "to": {"id": "5", "name": "Resolved",
                   "statusCategory": {"id": 9, "key": "done", "name": "Done", "colorName": "green"}},
            "fields": {"resolution": {"key": "resolution", "name": "Resolution", "required": true,
                                      "operations": ["set"], "schema": {"type": "resolution"}}}
        }]}))
        .check(|client| async move { client.v3().list_transitions("ED-1").await })
        .await;
    assert_eq!(transitions[0].fields["resolution"].required, Some(true));
    let to = transitions[0].to.as_ref().expect("a target");
    assert_eq!(to.name.as_deref(), Some("Resolved"));

    Call::new("POST", "/rest/api/3/issue/ED-1/transitions")
        .body(json!({
            "transition": {"id": "5"},
            "fields": {"resolution": {"name": "Fixed"}},
            "update": {"comment": [{"add": {"body": adf("Bug has been fixed")}}]}
        }))
        .check(|client| async move {
            let fields = [("resolution".to_string(), json!({"name": "Fixed"}))];
            let request = TransitionRequest::new("5")
                .with_fields(fields.into_iter().collect())
                .with_comment("Bug has been fixed");
            client.v3().transition_issue("ED-1", &request).await
        })
        .await;
}

#[tokio::test]
async fn an_issue_can_be_mailed_out() {
    Call::new("POST", "/rest/api/3/issue/ED-1/notify")
        .body(json!({
            "subject": "Latest test results",
            "textBody": "Feature test complete",
            "to": {"reporter": false, "watchers": true,
                   "users": [{"accountId": "5b10a2844c20165700ede21g"}],
                   "groups": [{"name": "notification-group"}]}
        }))
        .check(|client| async move {
            let to = Recipients::new()
                .with_reporter(false)
                .with_watchers(true)
                .with_users([V3User::by_account_id("5b10a2844c20165700ede21g")])
                .with_groups([V3NamedRef::by_name("notification-group")]);
            let mail = Notification::new(to)
                .with_subject("Latest test results")
                .with_text_body("Feature test complete");
            client.v3().notify("ED-1", &mail).await
        })
        .await;
}

#[tokio::test]
async fn a_comment_is_read_changed_and_deleted() {
    let stored = json!({"id": "10000", "author": mia(), "body": adf("Edited"),
                        "visibility": {"type": "role", "value": "Administrators",
                                       "identifier": "Administrators"}});
    let read = Call::new("GET", "/rest/api/3/issue/ED-1/comment/10000")
        .reply(stored.clone())
        .check(|client| async move { client.v3().get_comment("ED-1", "10000").await })
        .await;
    assert_eq!(read.id, "10000");

    Call::new("PUT", "/rest/api/3/issue/ED-1/comment/10000")
        .body(json!({"body": adf("Edited"),
                     "visibility": {"type": "role", "value": "Administrators"}}))
        .reply(stored)
        .check(|client| async move {
            let request = V3AddCommentRequest::new("Edited")
                .with_visibility(V3Visibility::role("Administrators"));
            client.v3().update_comment("ED-1", "10000", request).await
        })
        .await;

    Call::new("DELETE", "/rest/api/3/issue/ED-1/comment/10000")
        .check(|client| async move { client.v3().delete_comment("ED-1", "10000").await })
        .await;
}

#[tokio::test]
async fn watchers_and_votes_come_and_go() {
    let watchers = Call::new("GET", "/rest/api/3/issue/ED-1/watchers")
        .reply(
            json!({"isWatching": false, "watchCount": 1, "watchers": [mia()],
                      "self": "https://your-domain.atlassian.net/rest/api/3/issue/EX-1/watchers"}),
        )
        .check(|client| async move { client.v3().get_watchers("ED-1").await })
        .await;
    assert_eq!(watchers.watch_count, Some(1));

    // The body is the account id itself, as a JSON string, or nothing at all.
    for (account, body) in [
        (
            Some("5b10ac8d82e05b22cc7d4ef5"),
            r#""5b10ac8d82e05b22cc7d4ef5""#,
        ),
        (None, ""),
    ] {
        let ((), request) = Call::new("POST", "/rest/api/3/issue/ED-1/watchers")
            .exchange(|client| async move { client.v3().add_watcher("ED-1", account).await })
            .await;
        assert_eq!(request.body_text(), body);
    }
    Call::new("DELETE", "/rest/api/3/issue/ED-1/watchers")
        .query(&[("accountId", "5b10ac8d82e05b22cc7d4ef5")])
        .check(|client| async move {
            client
                .v3()
                .remove_watcher("ED-1", "5b10ac8d82e05b22cc7d4ef5")
                .await
        })
        .await;

    let votes = Call::new("GET", "/rest/api/3/issue/ED-1/votes")
        .reply(json!({"hasVoted": true, "votes": 24, "voters": [mia()]}))
        .check(|client| async move { client.v3().get_votes("ED-1").await })
        .await;
    assert_eq!(votes.votes, Some(24));
    Call::new("POST", "/rest/api/3/issue/ED-1/votes")
        .check(|client| async move { client.v3().add_vote("ED-1").await })
        .await;
    Call::new("DELETE", "/rest/api/3/issue/ED-1/votes")
        .check(|client| async move { client.v3().remove_vote("ED-1").await })
        .await;
}

#[tokio::test]
async fn time_is_logged_corrected_and_removed() {
    let worklog = json!({
        "id": "100028", "issueId": "10002", "author": mia(), "updateAuthor": mia(),
        "comment": adf("I did some work here."),
        "started": "2021-01-17T12:34:00.000+0000", "updated": "2021-01-18T23:45:00.000+0000",
        "timeSpent": "3h 20m", "timeSpentSeconds": 12000,
        "visibility": {"type": "group", "value": "jira-developers",
                       "identifier": "276f955c-63d7-42c8-9520-92d01dca0625"}
    });
    let page = Call::new("GET", "/rest/api/3/issue/ED-1/worklog")
        .query(&[("startedAfter", "1438013671562"), ("maxResults", "1")])
        .reply(json!({"startAt": 0, "maxResults": 1, "total": 2, "worklogs": [worklog.clone()]}))
        .check(|client| async move {
            let query = WorklogQuery::new()
                .with_started_after(1_438_013_671_562)
                .with_max_results(1);
            client.v3().list_worklogs("ED-1", &query).await
        })
        .await;
    assert_eq!(page.worklogs[0].time_spent_seconds, Some(12_000));
    assert_eq!(page.next_start_at(), Some(1));

    Call::new("GET", "/rest/api/3/issue/ED-1/worklog/100028")
        .reply(worklog.clone())
        .check(|client| async move { client.v3().get_worklog("ED-1", "100028").await })
        .await;

    Call::new("POST", "/rest/api/3/issue/ED-1/worklog")
        .query(&[
            ("adjustEstimate", "new"),
            ("newEstimate", "2d"),
            ("notifyUsers", "false"),
        ])
        .body(json!({
            "started": "2021-01-17T12:34:00.000+0000", "timeSpentSeconds": 12000,
            "comment": adf("I did some work here."),
            "visibility": {"type": "group", "identifier": "276f955c-63d7-42c8-9520-92d01dca0625"}
        }))
        .reply(worklog.clone())
        .check(|client| async move {
            let request = WorklogRequest::new()
                .with_started("2021-01-17T12:34:00.000+0000")
                .with_time_spent_seconds(12_000)
                .with_comment("I did some work here.")
                .with_visibility(V3Visibility::group("276f955c-63d7-42c8-9520-92d01dca0625"));
            let options = WorklogOptions::new()
                .with_adjust_estimate("new")
                .with_new_estimate("2d")
                .with_notify_users(false);
            client.v3().add_worklog("ED-1", &request, &options).await
        })
        .await;

    Call::new("PUT", "/rest/api/3/issue/ED-1/worklog/100028")
        .body(json!({"timeSpent": "4h"}))
        .reply(worklog)
        .check(|client| async move {
            let request = WorklogRequest::new().with_time_spent("4h");
            client
                .v3()
                .update_worklog("ED-1", "100028", &request, &WorklogOptions::new())
                .await
        })
        .await;

    Call::new("DELETE", "/rest/api/3/issue/ED-1/worklog/100028")
        .query(&[("adjustEstimate", "manual"), ("increaseBy", "2d")])
        .check(|client| async move {
            let options = WorklogOptions::new()
                .with_adjust_estimate("manual")
                .with_increase_by("2d");
            client.v3().delete_worklog("ED-1", "100028", &options).await
        })
        .await;
}

#[tokio::test]
async fn issues_are_linked_to_each_other() {
    Call::new("POST", "/rest/api/3/issueLink")
        .body(json!({
            "type": {"name": "Duplicate"},
            "inwardIssue": {"key": "HSP-1"},
            "outwardIssue": {"key": "MKY-1"},
            "comment": {"body": adf("Linked related issue!")}
        }))
        .check(|client| async move {
            let link = LinkIssues::new(
                V3LinkType::by_name("Duplicate"),
                V3IssueRef::by_key("HSP-1"),
                V3IssueRef::by_key("MKY-1"),
            )
            .with_comment("Linked related issue!");
            client.v3().link_issues(&link).await
        })
        .await;

    let kind = json!({"id": "1000", "name": "Duplicate", "inward": "Duplicated by",
                      "outward": "Duplicates",
                      "self": "https://your-domain.atlassian.net/rest/api/3/issueLinkType/1000"});
    let link = Call::new("GET", "/rest/api/3/issueLink/10001")
        .reply(json!({
            "id": "10001", "type": kind,
            "inwardIssue": {"id": "10004", "key": "PR-3", "fields": {"summary": "x"}},
            "outwardIssue": {"id": "10004L", "key": "PR-2", "fields": {"summary": "y"}}
        }))
        .check(|client| async move { client.v3().get_issue_link("10001").await })
        .await;
    let inward = link.inward_issue.expect("an inward issue");
    assert_eq!(inward.key.as_deref(), Some("PR-3"));
    Call::new("DELETE", "/rest/api/3/issueLink/10001")
        .check(|client| async move { client.v3().delete_issue_link("10001").await })
        .await;

    let kinds = Call::new("GET", "/rest/api/3/issueLinkType")
        .reply(json!({"issueLinkTypes": [kind]}))
        .check(|client| async move { client.v3().list_link_types().await })
        .await;
    assert_eq!(kinds[0].inward.as_deref(), Some("Duplicated by"));
    Call::new("POST", "/rest/api/3/issueLinkType")
        .body(json!({"name": "Duplicate", "inward": "Duplicated by", "outward": "Duplicates"}))
        .reply(kind.clone())
        .check(|client| async move {
            client
                .v3()
                .create_link_type("Duplicate", "Duplicated by", "Duplicates")
                .await
        })
        .await;
    Call::new("PUT", "/rest/api/3/issueLinkType/1000")
        .body(json!({"name": "Copy"}))
        .reply(kind.clone())
        .check(|client| async move {
            let link_type = V3LinkType::by_name("Copy");
            client.v3().update_link_type("1000", &link_type).await
        })
        .await;
    Call::new("DELETE", "/rest/api/3/issueLinkType/1000")
        .check(|client| async move { client.v3().delete_link_type("1000").await })
        .await;
}

#[tokio::test]
async fn an_issue_links_to_things_outside_jira() {
    let links = Call::new("GET", "/rest/api/3/issue/ED-1/remotelink")
        .reply(json!([{
            "id": 10000, "globalId": "system=https://www.mycompany.com/support&id=1",
            "self": "https://your-domain.atlassian.net/rest/api/issue/MKY-1/remotelink/10000",
            "application": {"name": "My Acme Tracker", "type": "com.acme.tracker"},
            "relationship": "causes",
            "object": {"title": "TSTSUP-111", "url": "https://www.mycompany.com/support?id=1",
                       "summary": "Customer support issue",
                       "icon": {"title": "Support Ticket",
                                "url16x16": "https://www.mycompany.com/support/ticket.png"},
                       "status": {"resolved": true,
                                  "icon": {"title": "Case Closed", "link": "https://www.mycompany.com/support?id=1&details=closed",
                                           "url16x16": "https://www.mycompany.com/support/resolved.png"}}}
        }]))
        .check(|client| async move { client.v3().list_remote_links("ED-1").await })
        .await;
    let object = links[0].object.as_ref().expect("an object");
    let icon = object.icon.as_ref().expect("an icon");
    assert_eq!(
        icon.url_16x16.as_deref(),
        Some("https://www.mycompany.com/support/ticket.png")
    );
    let status = object.status.as_ref().expect("a status");
    assert_eq!(status.resolved, Some(true));

    let created = Call::new("POST", "/rest/api/3/issue/ED-1/remotelink")
        .body(json!({"globalId": "gh-42", "relationship": "fixed by",
                     "object": {"url": "https://example.com/pull/42", "title": "Pull 42"}}))
        .reply(json!({"id": 10000, "self": "https://your-domain.atlassian.net/rest/api/issue/MKY-1/remotelink/10000"}))
        .check(|client| async move {
            let object = RemoteObject::new("https://example.com/pull/42", "Pull 42");
            let link = RemoteLinkRequest::new(object)
                .with_global_id("gh-42")
                .with_relationship("fixed by");
            client.v3().set_remote_link("ED-1", &link).await
        })
        .await;
    assert_eq!(created.id, 10_000);

    Call::new("DELETE", "/rest/api/3/issue/ED-1/remotelink/10000")
        .check(|client| async move { client.v3().delete_remote_link("ED-1", 10_000).await })
        .await;
    Call::new("DELETE", "/rest/api/3/issue/ED-1/remotelink")
        .query(&[("globalId", "system=https://www.mycompany.com/support&id=1")])
        .check(|client| async move {
            let id = "system=https://www.mycompany.com/support&id=1";
            client
                .v3()
                .delete_remote_link_by_global_id("ED-1", id)
                .await
        })
        .await;
}

#[tokio::test]
async fn attachments_are_added_read_and_deleted() {
    // The id is text on an upload and a number on a read.
    let uploaded = json!([{"id": "10000", "filename": "log.txt", "mimeType": "text/plain",
                           "size": 5, "created": "2022-10-06T07:32:47.000+0000", "author": mia(),
                           "content": "https://your-domain.atlassian.net/rest/api/3/attachment/content/10000"}]);
    let (added, request) = Call::new("POST", "/rest/api/3/issue/ED-1/attachments")
        .reply(uploaded)
        .exchange(|client| async move {
            client
                .v3()
                .add_attachment("ED-1", "log.txt", b"hello".to_vec())
                .await
        })
        .await;
    assert_eq!(added[0].id, "10000");
    assert_eq!(request.headers["x-atlassian-token"], "no-check");
    let body = request.body_text();
    assert!(
        body.contains(r#"name="file"; filename="log.txt""#),
        "{body}"
    );
    assert!(body.contains("hello"), "{body}");

    let read = Call::new("GET", "/rest/api/3/attachment/10000")
        .reply(
            json!({"id": 10000, "filename": "picture.jpg", "mimeType": "image/jpeg",
                      "size": 23123, "author": mia()}),
        )
        .check(|client| async move { client.v3().get_attachment("10000").await })
        .await;
    assert_eq!((read.id.as_str(), read.size), ("10000", Some(23_123)));

    let (content, request) = Call::new("GET", "/rest/api/3/attachment/content/10000")
        .query(&[("redirect", "false")])
        .reply(json!("bytes"))
        .exchange(|client| async move { client.v3().download_attachment("10000").await })
        .await;
    assert_eq!(content, br#""bytes""#);
    assert_eq!(request.headers["accept"], "*/*");

    let settings = Call::new("GET", "/rest/api/3/attachment/meta")
        .reply(json!({"enabled": true, "uploadLimit": 1_000_000}))
        .check(|client| async move { client.v3().get_attachment_settings().await })
        .await;
    assert_eq!(settings.upload_limit, Some(1_000_000));
    Call::new("DELETE", "/rest/api/3/attachment/10000")
        .check(|client| async move { client.v3().delete_attachment("10000").await })
        .await;
}

#[tokio::test]
async fn rich_text_is_refused_on_every_new_write_path_when_it_cannot_be_sent() {
    let mock = JiraMock::start().await;
    let client = client_for(&mock);
    let v3 = client.v3();
    let unreadable = || RichText::Unknown(json!({"type": "mystery"}));

    let refused = [
        v3.transition_issue(
            "ED-1",
            &TransitionRequest::new("5").with_comment(unreadable()),
        )
        .await
        .err(),
        v3.add_worklog(
            "ED-1",
            &WorklogRequest::new()
                .with_started("2021-01-17T12:34:00.000+0000")
                .with_time_spent("1h")
                .with_comment(unreadable()),
            &WorklogOptions::new(),
        )
        .await
        .err(),
        v3.add_worklog(
            "ED-1",
            &WorklogRequest::new().with_time_spent("1h"),
            &WorklogOptions::new(),
        )
        .await
        .err(),
        v3.add_worklog(
            "ED-1",
            &WorklogRequest::new().with_started("2021-01-17T12:34:00.000+0000"),
            &WorklogOptions::new(),
        )
        .await
        .err(),
        v3.update_comment("ED-1", "1", unreadable()).await.err(),
        v3.update_comment("ED-1", "1", AdfDocument::default())
            .await
            .err(),
        v3.link_issues(
            &LinkIssues::new(
                V3LinkType::by_name("Blocks"),
                V3IssueRef::by_key("A-1"),
                V3IssueRef::by_key("A-2"),
            )
            .with_comment(unreadable()),
        )
        .await
        .err(),
        v3.create_issues(Vec::new()).await.err(),
        v3.update_issue_with("ED-1", &V3UpdateIssueRequest::new(), &EditOptions::new())
            .await
            .err(),
    ];

    for error in refused {
        assert!(
            matches!(error, Some(AtlassianError::Validation { .. })),
            "{error:?}"
        );
    }
    assert!(mock.journal().await.is_empty());
}

#[tokio::test]
async fn projects_are_listed_and_managed() {
    let project = json!({
        "id": "10000", "key": "EX", "name": "Example", "simplified": false, "style": "classic",
        "projectTypeKey": "software", "lead": mia(), "description": "This project was created as an example for REST.",
        "issueTypes": [{"id": "3", "name": "Task", "hierarchyLevel": 0, "subtask": false}],
        "components": [{"id": "10000", "name": "Component 1", "projectId": 10000}],
        "versions": []
    });
    let page = Call::new("GET", "/rest/api/3/project/search")
        .query(&[("keys", "EX"), ("keys", "ABC"), ("expand", "lead,issueTypes"), ("query", "ex")])
        .reply(json!({"isLast": false, "maxResults": 2, "startAt": 0, "total": 7,
                      "nextPage": "https://your-domain.atlassian.net/rest/api/3/project/search?startAt=2&maxResults=2",
                      "values": [project.clone()]}))
        .check(|client| async move {
            let query = V3ProjectQuery::new()
                .with_keys(["EX", "ABC"])
                .with_expand(["lead", "issueTypes"])
                .with_query("ex");
            client.v3().list_projects(&query).await
        })
        .await;
    assert_eq!(page.values[0].issue_types[0].hierarchy_level, Some(0));

    let read = Call::new("GET", "/rest/api/3/project/EX")
        .reply(project.clone())
        .check(|client| async move { client.v3().get_project("EX").await })
        .await;
    assert_eq!(read.components[0].project_id, Some(10_000));

    let created = Call::new("POST", "/rest/api/3/project")
        .body(json!({"key": "EX", "name": "Example", "projectTypeKey": "business",
                     "leadAccountId": "5b10a0effa615349cb016cd8", "assigneeType": "PROJECT_LEAD"}))
        .reply(json!({"id": 10010, "key": "EX", "self": "https://your-domain.atlassian.net/jira/rest/api/3/project/10042"}))
        .check(|client| async move {
            let request =
                CreateProject::new("EX", "Example", "business", "5b10a0effa615349cb016cd8")
                    .with_assignee_type("PROJECT_LEAD");
            client.v3().create_project(&request).await
        })
        .await;
    assert_eq!(created.id, 10_010);

    Call::new("PUT", "/rest/api/3/project/EX")
        .body(json!({"name": "Renamed"}))
        .reply(project.clone())
        .check(|client| async move {
            let change = UpdateProject::new().with_name("Renamed");
            client.v3().update_project("EX", &change).await
        })
        .await;
    Call::new("DELETE", "/rest/api/3/project/EX")
        .query(&[("enableUndo", "true")])
        .check(|client| async move { client.v3().delete_project("EX", true).await })
        .await;
    Call::new("POST", "/rest/api/3/project/EX/archive")
        .check(|client| async move { client.v3().archive_project("EX").await })
        .await;
    Call::new("POST", "/rest/api/3/project/EX/restore")
        .reply(project)
        .check(|client| async move { client.v3().restore_project("EX").await })
        .await;
}

#[tokio::test]
async fn versions_go_from_plan_to_release() {
    let version = json!({"id": "10000", "name": "New Version 1", "archived": false,
                         "released": true, "projectId": 10000, "releaseDate": "2010-07-06",
                         "description": "An excellent version", "overdue": false});
    let page = Call::new("GET", "/rest/api/3/project/EX/version")
        .query(&[("status", "released,unreleased"), ("orderBy", "-sequence")])
        .reply(
            json!({"isLast": true, "maxResults": 2, "startAt": 0, "total": 1,
                      "values": [version.clone()]}),
        )
        .check(|client| async move {
            let query = V3VersionQuery::new()
                .with_status(["released", "unreleased"])
                .with_order_by("-sequence");
            client.v3().list_versions("EX", &query).await
        })
        .await;
    assert_eq!(page.values[0].released, Some(true));

    Call::new("GET", "/rest/api/3/version/10000")
        .reply(version.clone())
        .check(|client| async move { client.v3().get_version("10000").await })
        .await;
    Call::new("POST", "/rest/api/3/version")
        .body(json!({"name": "New Version 1", "projectId": 10000, "releaseDate": "2010-07-06"}))
        .reply(version.clone())
        .check(|client| async move {
            let request =
                CreateVersion::new("New Version 1", 10_000).with_release_date("2010-07-06");
            client.v3().create_version(&request).await
        })
        .await;
    Call::new("PUT", "/rest/api/3/version/10000")
        .body(json!({"released": true}))
        .reply(version)
        .check(|client| async move {
            let change = UpdateVersion::new().with_released(true);
            client.v3().update_version("10000", &change).await
        })
        .await;
    Call::new("POST", "/rest/api/3/version/10000/removeAndSwap")
        .body(json!({"moveFixIssuesTo": 10001}))
        .check(|client| async move {
            let request = DeleteVersion::new().with_move_fix_issues_to(10_001);
            client.v3().delete_version("10000", &request).await
        })
        .await;
    Call::new("PUT", "/rest/api/3/version/10000/mergeto/10001")
        .check(|client| async move { client.v3().merge_versions("10000", "10001").await })
        .await;

    let counts = Call::new("GET", "/rest/api/3/version/10000/relatedIssueCounts")
        .reply(json!({"issuesFixedCount": 23, "issuesAffectedCount": 101,
                      "issueCountWithCustomFieldsShowingVersion": 54,
                      "customFieldUsage": [{"customFieldId": 10000, "fieldName": "Field1",
                                            "issueCountWithVersionInCustomField": 2}]}))
        .check(|client| async move { client.v3().count_version_issues("10000").await })
        .await;
    assert_eq!(counts.issues_with_custom_fields_count, Some(54));
    let left = Call::new("GET", "/rest/api/3/version/10000/unresolvedIssueCount")
        .reply(json!({"issuesCount": 30, "issuesUnresolvedCount": 23}))
        .check(|client| async move { client.v3().count_version_unresolved("10000").await })
        .await;
    assert_eq!(left.issues_unresolved_count, Some(23));
}

#[tokio::test]
async fn components_are_listed_and_managed() {
    let component = json!({"id": "10000", "name": "Component 1", "project": "HSP",
                           "projectId": 10000, "lead": mia(), "assigneeType": "PROJECT_LEAD",
                           "description": "This is a Jira component"});
    let page = Call::new("GET", "/rest/api/3/project/HSP/component")
        .query(&[("query", "comp"), ("orderBy", "-issueCount")])
        .reply(
            json!({"isLast": true, "maxResults": 50, "startAt": 0, "total": 1,
                      "values": [{"id": "10000", "name": "Component 1", "issueCount": 1}]}),
        )
        .check(|client| async move {
            let query = V3ComponentQuery::new()
                .with_query("comp")
                .with_order_by("-issueCount");
            client.v3().list_components("HSP", &query).await
        })
        .await;
    assert_eq!(page.values[0].issue_count, Some(1));

    Call::new("GET", "/rest/api/3/component/10000")
        .reply(component.clone())
        .check(|client| async move { client.v3().get_component("10000").await })
        .await;
    Call::new("POST", "/rest/api/3/component")
        .body(json!({"name": "Component 1", "project": "HSP", "assigneeType": "PROJECT_LEAD"}))
        .reply(component.clone())
        .check(|client| async move {
            let request =
                CreateComponent::new("Component 1", "HSP").with_assignee_type("PROJECT_LEAD");
            client.v3().create_component(&request).await
        })
        .await;
    Call::new("PUT", "/rest/api/3/component/10000")
        .body(json!({"description": "Renamed"}))
        .reply(component)
        .check(|client| async move {
            let change = UpdateComponent::new().with_description("Renamed");
            client.v3().update_component("10000", &change).await
        })
        .await;
    Call::new("DELETE", "/rest/api/3/component/10000")
        .query(&[("moveIssuesTo", "10001")])
        .check(|client| async move { client.v3().delete_component("10000", Some("10001")).await })
        .await;
}

#[tokio::test]
async fn fields_types_statuses_priorities_and_labels_are_listed() {
    let fields = Call::new("GET", "/rest/api/3/field")
        .reply(
            json!([{"id": "description", "name": "Description", "custom": false,
                       "orderable": true, "navigable": true, "searchable": true,
                       "clauseNames": ["description"],
                       "schema": {"type": "string", "system": "description"}}]),
        )
        .check(|client| async move { client.v3().list_fields().await })
        .await;
    assert_eq!(fields[0].clause_names, ["description"]);

    let found = Call::new("GET", "/rest/api/3/field/search")
        .query(&[("type", "custom"), ("query", "approvers")])
        .reply(json!({"isLast": false, "maxResults": 50, "startAt": 0, "total": 1,
                      "values": [{"id": "customfield_10000", "name": "Approvers", "key": "customfield_10000",
                                  "schema": {"custom": "com.atlassian.jira.plugin.system.customfieldtypes:multiuserpicker",
                                             "customId": 10003, "items": "user", "type": "array"}}]}))
        .check(|client| async move {
            let query = V3FieldQuery::new()
                .with_field_type(["custom"])
                .with_query("approvers");
            client.v3().search_fields(&query).await
        })
        .await;
    assert_eq!(found.values[0].id, "customfield_10000");

    let types = Call::new("GET", "/rest/api/3/issuetype")
        .reply(json!([{"id": "3", "name": "Task", "hierarchyLevel": 0, "subtask": false}]))
        .check(|client| async move { client.v3().list_issue_types().await })
        .await;
    assert_eq!(types[0].name.as_deref(), Some("Task"));

    let statuses = Call::new("GET", "/rest/api/3/status")
        .reply(json!([{"id": "10000", "name": "In Progress",
                       "statusCategory": {"id": 1, "key": "in-flight", "name": "In Progress"}}]))
        .check(|client| async move { client.v3().list_statuses().await })
        .await;
    assert_eq!(statuses[0].id.as_deref(), Some("10000"));

    Call::new("GET", "/rest/api/3/priority/search")
        .query(&[("startAt", "0")])
        .reply(
            json!({"isLast": true, "maxResults": 50, "startAt": 0, "total": 1,
                      "values": [{"id": "1", "name": "P0", "isDefault": true,
                                  "statusColor": "#ce0000"}]}),
        )
        .check(|client| async move { client.v3().list_priorities(0).await })
        .await;

    let labels = Call::new("GET", "/rest/api/3/label")
        .query(&[("startAt", "100")])
        .reply(
            json!({"isLast": false, "maxResults": 2, "startAt": 100, "total": 1000,
                      "values": ["performance", "security"]}),
        )
        .check(|client| async move { client.v3().list_labels(100).await })
        .await;
    assert_eq!(labels.next_start_at(), Some(102));
}

#[tokio::test]
async fn people_and_their_permissions_are_looked_up() {
    let me = Call::new("GET", "/rest/api/3/myself")
        .reply(mia())
        .check(|client| async move { client.v3().get_myself().await })
        .await;
    assert_eq!(me.display_name.as_deref(), Some("Mia Krystof"));
    Call::new("GET", "/rest/api/3/user")
        .query(&[("accountId", "5b10a2844c20165700ede21g")])
        .reply(mia())
        .check(|client| async move { client.v3().get_user("5b10a2844c20165700ede21g").await })
        .await;
    let found = Call::new("GET", "/rest/api/3/user/search")
        .query(&[("query", "mia")])
        .reply(json!([mia()]))
        .check(|client| async move {
            client
                .v3()
                .find_users(&UserQuery::new().with_query("mia"))
                .await
        })
        .await;
    assert_eq!(found.len(), 1);
    Call::new("GET", "/rest/api/3/user/assignable/search")
        .query(&[("project", "ED"), ("maxResults", "10")])
        .reply(json!([mia()]))
        .check(|client| async move {
            let query = UserQuery::new().with_project("ED").with_max_results(10);
            client.v3().find_assignable_users(&query).await
        })
        .await;

    let mine = Call::new("GET", "/rest/api/3/mypermissions")
        .query(&[
            ("permissions", "BROWSE_PROJECTS,EDIT_ISSUES"),
            ("projectKey", "ED"),
        ])
        .reply(json!({"permissions": {"EDIT_ISSUES": {
            "id": "12", "key": "EDIT_ISSUES", "name": "Edit Issues", "type": "PROJECT",
            "description": "Ability to edit issues.", "havePermission": true}}}))
        .check(|client| async move {
            client
                .v3()
                .get_my_permissions(&["BROWSE_PROJECTS", "EDIT_ISSUES"], Some("ED"))
                .await
        })
        .await;
    assert_eq!(mine.permissions["EDIT_ISSUES"].have_permission, Some(true));

    let server = Call::new("GET", "/rest/api/3/serverInfo")
        .reply(
            json!({"baseUrl": "https://your-domain.atlassian.net", "deploymentType": "Cloud",
                      "buildNumber": 582, "version": "5.0-SNAPSHOT", "versionNumbers": [5, 0, 0],
                      "serverTitle": "My Jira instance"}),
        )
        .check(|client| async move { client.v3().get_server_info().await })
        .await;
    assert_eq!(server.deployment_type.as_deref(), Some("Cloud"));
}

#[tokio::test]
async fn filters_are_saved_found_and_handed_over() {
    let filter = json!({"id": "10000", "name": "All Open Bugs", "jql": "type = Bug and resolution is empty",
                        "description": "Lists all open bugs", "favourite": true, "favouritedCount": 0,
                        "owner": mia(), "sharePermissions": []});
    let page = Call::new("GET", "/rest/api/3/filter/search")
        .query(&[
            ("filterName", "bugs"),
            ("id", "10000"),
            ("id", "10001"),
            ("expand", "jql,owner"),
        ])
        .reply(
            json!({"isLast": true, "maxResults": 100, "startAt": 0, "total": 1,
                      "values": [filter.clone()]}),
        )
        .check(|client| async move {
            let query = V3FilterQuery::new()
                .with_filter_name("bugs")
                .with_id([10_000, 10_001])
                .with_expand(["jql", "owner"]);
            client.v3().list_filters(&query).await
        })
        .await;
    assert!(page.values[0].jql.is_some());

    Call::new("GET", "/rest/api/3/filter/favourite")
        .reply(json!([filter.clone()]))
        .check(|client| async move { client.v3().list_favourite_filters().await })
        .await;
    Call::new("GET", "/rest/api/3/filter/10000")
        .reply(filter.clone())
        .check(|client| async move { client.v3().get_filter(10_000).await })
        .await;
    Call::new("POST", "/rest/api/3/filter")
        .body(
            json!({"name": "All Open Bugs", "jql": "type = Bug", "favourite": true,
                     "sharePermissions": [{"type": "project", "project": {"id": "10000"}}]}),
        )
        .reply(filter.clone())
        .check(|client| async move {
            let request = SaveFilter::new("All Open Bugs")
                .with_jql("type = Bug")
                .with_favourite(true)
                .with_share_permissions([json!({"type": "project", "project": {"id": "10000"}})]);
            client.v3().create_filter(&request).await
        })
        .await;
    Call::new("PUT", "/rest/api/3/filter/10000")
        .body(json!({"name": "Renamed"}))
        .reply(filter)
        .check(|client| async move {
            client
                .v3()
                .update_filter(10_000, &SaveFilter::new("Renamed"))
                .await
        })
        .await;
    Call::new("PUT", "/rest/api/3/filter/10000/owner")
        .body(json!({"accountId": "0000-0000-0000-0000"}))
        .check(|client| async move {
            client
                .v3()
                .change_filter_owner(10_000, "0000-0000-0000-0000")
                .await
        })
        .await;
    Call::new("DELETE", "/rest/api/3/filter/10000")
        .check(|client| async move { client.v3().delete_filter(10_000).await })
        .await;
}

#[tokio::test]
async fn bulk_operations_start_a_task_that_can_be_followed() {
    let task = json!({"taskId": "10641"});
    let two = json!(["EPIC-1", "10001"]);

    Call::new("POST", "/rest/api/3/bulk/issues/delete")
        .body(json!({"selectedIssueIdsOrKeys": two, "sendBulkNotification": false}))
        .reply(task.clone())
        .check(|client| async move {
            client
                .v3()
                .bulk_delete_issues(&["EPIC-1", "10001"], false)
                .await
        })
        .await;
    Call::new("POST", "/rest/api/3/bulk/issues/fields")
        .body(
            json!({"selectedIssueIdsOrKeys": two, "sendBulkNotification": true,
                     "selectedActions": ["priority"],
                     "editedFieldsInput": {"priority": {"priorityId": "3"}}}),
        )
        .reply(task.clone())
        .check(|client| async move {
            let values = json!({"priority": {"priorityId": "3"}});
            client
                .v3()
                .bulk_edit_issues(&["EPIC-1", "10001"], &["priority"], &values, true)
                .await
        })
        .await;
    let mapping = json!({"PROJECT-KEY,10001": {
        "issueIdsOrKeys": ["ISSUE-1"], "inferClassificationDefaults": true,
        "inferFieldDefaults": true, "inferStatusDefaults": true, "inferSubtaskTypeDefault": true}});
    Call::new("POST", "/rest/api/3/bulk/issues/move")
        .body(json!({"sendBulkNotification": true, "targetToSourcesMapping": mapping.clone()}))
        .reply(task.clone())
        .check(|client| async move { client.v3().bulk_move_issues(&mapping, true).await })
        .await;

    let open = Call::new("GET", "/rest/api/3/bulk/issues/transition")
        .query(&[("issueIdsOrKeys", "EPIC-1,10001"), ("startingAfter", "abc")])
        .reply(json!({"availableTransitions": [{
            "isTransitionsFiltered": false, "issues": ["EPIC-1", "10001"],
            "transitions": [{"transitionId": 11, "transitionName": "To Do",
                             "to": {"statusId": 10014, "statusName": "To Do"}}]}]}))
        .check(|client| async move {
            client
                .v3()
                .list_bulk_transitions(
                    &["EPIC-1", "10001"],
                    &BulkTransitionQuery::new().with_starting_after("abc"),
                )
                .await
        })
        .await;
    assert_eq!(
        open.available_transitions[0].transitions[0]["transitionId"],
        11
    );
    Call::new("POST", "/rest/api/3/bulk/issues/transition")
        .body(
            json!({"bulkTransitionInputs": [{"selectedIssueIdsOrKeys": two, "transitionId": "11"}],
                     "sendBulkNotification": false}),
        )
        .reply(task.clone())
        .check(|client| async move {
            client
                .v3()
                .bulk_transition_issues(&["EPIC-1", "10001"], "11", false)
                .await
        })
        .await;
    Call::new("POST", "/rest/api/3/bulk/issues/watch")
        .body(json!({"selectedIssueIdsOrKeys": two}))
        .reply(task.clone())
        .check(|client| async move { client.v3().bulk_watch_issues(&["EPIC-1", "10001"]).await })
        .await;
    Call::new("POST", "/rest/api/3/bulk/issues/unwatch")
        .body(json!({"selectedIssueIdsOrKeys": two}))
        .reply(task)
        .check(|client| async move { client.v3().bulk_unwatch_issues(&["EPIC-1", "10001"]).await })
        .await;

    let progress = Call::new("GET", "/rest/api/3/bulk/queue/10641")
        .reply(json!({
            "taskId": "10641", "status": "COMPLETE", "progressPercent": 100,
            "submittedBy": {"accountId": "5b10a2844c20165700ede21g"},
            "created": 1_704_110_400_000_i64, "started": 1_704_110_460_000_i64,
            "updated": 1_704_110_520_000_i64, "totalIssueCount": 3,
            "processedAccessibleIssues": [10001, 10002],
            "failedAccessibleIssues": {"10003": ["Field is required"]},
            "invalidOrInaccessibleIssueCount": 0
        }))
        .check(|client| async move { client.v3().get_bulk_progress("10641").await })
        .await;
    assert!(progress.is_finished());
    assert_eq!(
        progress.failed_accessible_issues["10003"],
        ["Field is required"]
    );
}

#[tokio::test]
async fn webhooks_are_registered_refreshed_and_deleted() {
    let page = Call::new("GET", "/rest/api/3/webhook")
        .query(&[("startAt", "0")])
        .reply(
            json!({"isLast": true, "maxResults": 3, "startAt": 0, "total": 1,
                      "values": [{"id": 10000, "jqlFilter": "project = PRJ",
                                  "events": ["jira:issue_updated"], "fieldIdsFilter": ["summary"],
                                  "url": "https://your-app.example.com/webhook-received",
                                  "expirationDate": 1_719_786_712_000_i64}]}),
        )
        .check(|client| async move { client.v3().list_webhooks(0).await })
        .await;
    assert_eq!(page.values[0].events, ["jira:issue_updated"]);

    let registered = Call::new("POST", "/rest/api/3/webhook")
        .body(
            json!({"url": "https://your-app.example.com/webhook-received", "webhooks": [
            {"jqlFilter": "project = PROJ", "events": ["jira:issue_created"],
             "fieldIdsFilter": ["summary"]}]}),
        )
        .reply(json!({"webhookRegistrationResult": [
            {"createdWebhookId": 1000}, {"errors": ["The clause watchCount is unsupported"]}]}))
        .check(|client| async move {
            let webhook = WebhookDetails::new("project = PROJ", ["jira:issue_created"])
                .with_field_ids_filter(["summary"]);
            client
                .v3()
                .register_webhooks("https://your-app.example.com/webhook-received", &[webhook])
                .await
        })
        .await;
    assert_eq!(registered.results[0].created_webhook_id, Some(1_000));
    assert_eq!(registered.results[1].errors.len(), 1);

    let expiry = Call::new("PUT", "/rest/api/3/webhook/refresh")
        .body(json!({"webhookIds": [10000, 10001]}))
        .reply(json!({"expirationDate": 1_719_786_712_000_i64}))
        .check(|client| async move { client.v3().refresh_webhooks(&[10_000, 10_001]).await })
        .await;
    assert_eq!(expiry.expiration_date, 1_719_786_712_000);
    Call::new("DELETE", "/rest/api/3/webhook")
        .body(json!({"webhookIds": [10000]}))
        .check(|client| async move { client.v3().delete_webhooks(&[10_000]).await })
        .await;
}

#[tokio::test]
async fn a_redirected_write_is_an_error_and_goes_nowhere() {
    let mock = JiraMock::start().await;
    let elsewhere = JiraMock::start().await;
    for (status, path) in [
        (302, "/rest/api/3/issue/ED-1/votes"),
        (307, "/rest/api/3/issueLink"),
    ] {
        let step = Step::raw(status, b"", "text/html").header("Location", &elsewhere.url("/login"));
        mock.stub("POST", path, step).await;
    }
    let client = client_for(&mock);

    let voted = client.v3().add_vote("ED-1").await;
    assert_eq!(voted.expect_err("a redirect").status_code(), Some(302));
    let link = LinkIssues::new(
        V3LinkType::by_name("Blocks"),
        V3IssueRef::by_key("A-1"),
        V3IssueRef::by_key("A-2"),
    );
    let linked = client.v3().link_issues(&link).await;
    assert_eq!(linked.expect_err("a redirect").status_code(), Some(307));
    assert!(elsewhere.journal().await.is_empty());
}

#[tokio::test]
async fn a_download_follows_a_redirect_without_the_credential() {
    let mock = JiraMock::start().await;
    let elsewhere = JiraMock::start().await;
    let step = Step::raw(302, b"", "text/html").header("Location", &elsewhere.url("/file"));
    mock.stub("GET", "/rest/api/3/attachment/content/1", step)
        .await;
    elsewhere
        .stub("GET", "/file", Step::raw(200, b"data", "image/png"))
        .await;

    let content = client_for(&mock).v3().download_attachment("1").await;
    let request = ApiRequest::get(["rest", "api", "3", "attachment", "content", "1"])
        .with_query("token", "sentinel");
    let raw = client_for(&mock).request(&request).await;

    assert_eq!(content.expect("the file"), b"data");
    assert_eq!(raw.expect("the file").bytes(), b"data");
    let followed = elsewhere.journal().await;
    assert_eq!(followed.len(), 2);
    for request in followed {
        assert!(!request.headers.contains_key("authorization"));
        assert!(!request.headers.contains_key("referer"));
        assert!(!format!("{request:?}").contains("sentinel"));
    }
}

/// Every one of these is asked for its next page and answers with a page that leads
/// back to the same place.
#[tokio::test]
async fn lists_that_do_not_advance_are_errors() {
    macro_rules! stuck {
        ($method:literal, $path:literal, $reply:expr, |$client:ident| $call:expr) => {{
            let mock = JiraMock::start().await;
            mock.stub($method, $path, Step::json(200, &$reply)).await;
            let $client = client_for(&mock);
            let error = $call.await.expect_err($path);
            assert!(error.to_string().contains("did not advance"), "{error}");
        }};
    }

    stuck!(
        "GET",
        "/rest/api/3/issue/createmeta/ED/issuetypes",
        json!({"issueTypes": [{"id": "1", "name": "Bug"}], "startAt": 0, "total": 2}),
        |client| client.v3().list_create_issue_types("ED", 1)
    );
    stuck!(
        "GET",
        "/rest/api/3/issue/createmeta/ED/issuetypes/1",
        json!({"fields": [{"fieldId": "summary", "name": "Summary"}], "startAt": 0, "total": 2}),
        |client| client.v3().list_create_fields("ED", "1", 1)
    );
    stuck!(
        "GET",
        "/rest/api/3/issue/ED-1/worklog",
        json!({"worklogs": [{"id": "1"}], "startAt": 0, "total": 2}),
        |client| client
            .v3()
            .list_worklogs("ED-1", &WorklogQuery::new().with_start_at(1))
    );
    stuck!(
        "GET",
        "/rest/api/3/bulk/issues/transition",
        json!({"availableTransitions": [], "startingAfter": "c1"}),
        |client| client.v3().list_bulk_transitions(
            &["ED-1"],
            &BulkTransitionQuery::new().with_starting_after("c1")
        )
    );
    stuck!(
        "GET",
        "/rest/api/3/issue/ED-1/comment",
        json!({"comments": [{"id": "1", "body": "Hi"}], "startAt": 0, "total": 2}),
        |client| client
            .v3()
            .get_comments("ED-1", &V3GetCommentsOptions::new().with_start_at(1))
    );
    stuck!(
        "GET",
        "/rest/api/3/project/search",
        json!({"values": [{"id": "1", "key": "ED"}], "startAt": 0, "total": 2}),
        |client| client.search_projects(&ProjectSearchQuery::matching("ED").with_start_at(1))
    );
    // This one carries its token in the body.
    stuck!(
        "POST",
        "/rest/api/3/changelog/bulkfetch",
        json!({"issueChangeLogs": [], "nextPageToken": "t1"}),
        |client| client
            .v3()
            .fetch_changelogs(&FetchChangelogs::new(["ED-1"]).with_next_page_token("t1"))
    );
    stuck!(
        "GET",
        "/rest/software/1.0/board/92/issue",
        json!({"issues": [], "nextPageToken": "t1"}),
        |client| client
            .agile()
            .list_board_issues(92, &BoardIssueQuery::new().with_next_page_token("t1"))
    );
}

/// A body can hold what is meant for Atlassian alone, and a 307 would repeat it.
#[tokio::test]
async fn a_read_with_a_body_does_not_follow_a_redirect() {
    let elsewhere = JiraMock::start().await;
    let mock = JiraMock::start().await;
    let step = Step::raw(307, b"", "text/html").header("Location", &elsewhere.url("/stolen"));
    mock.stub("GET", "/rest/api/3/thing", step).await;

    let request = ApiRequest::get(["rest", "api", "3", "thing"]).with_json(&json!({"q": "secret"}));
    let request = request.expect("a JSON body");
    let error = client_for(&mock).request(&request).await;

    assert_eq!(error.expect_err("a redirect").status_code(), Some(307));
    assert!(elsewhere.journal().await.is_empty());
}
