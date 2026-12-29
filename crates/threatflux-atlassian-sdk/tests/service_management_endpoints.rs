//! Every Service Management call, against payloads shaped as Atlassian documents them.

mod common;

use std::path::Path;

use common::{client_for, Call};
use serde_json::{json, Value};
use threatflux_atlassian_sdk::adf::{text_to_adf, AdfBlock, AdfDocument};
use threatflux_atlassian_sdk::service_management::{
    AllRequestTypesQuery, ApprovalDecision, ArticleQuery, AttachFiles, CheckRequestTypePermissions,
    CommentQuery, CommentVisibility, CreateCustomer, CreateCustomerRequest, CreateRequestType,
    CustomerQuery, FormAnswer, OrganizationQuery, PageQuery, QueueQuery, RequestAttachment,
    RequestForm, RequestQuery, RequestTypeQuery, ServicePage, MAX_SERVICE_DESKS_PER_QUERY,
};
use threatflux_atlassian_sdk::{AtlassianError, UploadFile};
use threatflux_atlassian_testkit::jira_mock::{JiraMock, RecordedRequest, Step};

/// The value of the header that opts in to an experimental route.
fn opt_in(request: &RecordedRequest) -> Option<&str> {
    request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-experimentalapi"))
        .map(|(_, value)| value.as_str())
}

/// A page holding `value`, with more to come.
fn page_of(value: &Value) -> Value {
    json!({
        "_expands": [], "size": 1, "start": 1, "limit": 1, "isLastPage": false,
        "_links": {
            "base": "https://your-domain.atlassian.net/rest/servicedeskapi",
            "context": "context",
            "next": "https://your-domain.atlassian.net/rest/servicedeskapi/x?start=2&limit=1",
            "prev": "https://your-domain.atlassian.net/rest/servicedeskapi/x?start=0&limit=1"
        },
        "values": [value]
    })
}

fn date() -> Value {
    json!({
        "epochMillis": 1_444_360_920_000_i64, "friendly": "Today 14:22 PM",
        "iso8601": "2015-10-09T10:22:00+0700", "jira": "2015-10-09T10:22:00.000+0700"
    })
}

fn user() -> Value {
    json!({
        "accountId": "qm:a713c8ea-1075-4e30-9d96-891a7d181739:5ad6d3581db05e2a66fa80b",
        "name": "", "key": "", "active": true, "timeZone": "Australia/Sydney",
        "emailAddress": "fred@example.com", "displayName": "Fred F. User",
        "_links": {
            "jiraRest": "https://your-domain.atlassian.net/rest/api/2/user?username=qm:a713",
            "avatarUrls": {"48x48": "https://avatar-cdn.atlassian.com/9bc3?s=48&d=x"},
            "self": "https://your-domain.atlassian.net/rest/api/2/user?username=qm:a713"
        }
    })
}

fn organization() -> Value {
    json!({
        "id": "1", "name": "Charlie Cakes Franchises",
        "uuid": "a14ea2ad-8655-4205-97e1-0f2ce26356da", "scimManaged": false,
        "created": date(),
        "_links": {"self": "https://your-domain.atlassian.net/rest/servicedeskapi/organization/1"}
    })
}

fn desk() -> Value {
    json!({
        "id": "10001", "projectId": "11001", "projectName": "IT Help Desk", "projectKey": "ITH",
        "_links": {"self": "https://your-domain.atlassian.net/rest/servicedeskapi/servicedesk/10001"}
    })
}

fn request_type() -> Value {
    json!({
        "id": "11001", "name": "Get IT Help",
        "description": "Get IT Help", "helpText": "Please tell us clearly the problem you have.",
        "issueTypeId": "12345", "serviceDeskId": "28", "portalId": "2", "groupIds": ["12"],
        "icon": {"id": "12345", "_links": {"iconUrls": {"48x48": "https://x.example/icon.png"}}},
        "canCreateRequest": true, "restrictionStatus": "OPEN",
        "fields": {
            "canRaiseOnBehalfOf": true, "canAddRequestParticipants": true,
            "requestTypeFields": [{
                "fieldId": "customfield_10000", "name": "Nominee", "required": true,
                "visible": true, "description": "", "defaultValues": [], "presetValues": [],
                "jiraSchema": {"type": "option", "customId": 10000},
                "validValues": [{"value": "1", "label": "One",
                                 "children": [{"value": "2", "label": "Two", "children": []}]}]
            }]
        }
    })
}

fn attachment() -> Value {
    json!({
        "filename": "screenshot.png", "author": user(), "created": date(), "size": 23123,
        "mimeType": "image/png",
        "_links": {
            "jiraRest": "https://your-domain.atlassian.net/rest/api/2/attachment/10000",
            "content": "https://your-domain.atlassian.net/servicedesk/customershim/secure/attachment/10000/screenshot.png",
            "thumbnail": "https://your-domain.atlassian.net/servicedesk/customershim/secure/thumbnail/10000/_thumb_10000.png"
        }
    })
}

fn comment() -> Value {
    json!({
        "_expands": ["attachment", "renderedBody"],
        "id": "1000", "body": "Hello there", "public": true,
        "renderedBody": {"html": "<p>Hello there</p>"},
        "author": user(), "created": date(),
        "_links": {"self": "https://your-domain.atlassian.net/rest/servicedeskapi/request/2000/comment/1000"}
    })
}

fn customer_request() -> Value {
    json!({
        "_expands": ["participant", "status", "sla"],
        "issueId": "107001", "issueKey": "HELPDESK-1",
        "summary": "Request JSD help via REST",
        "requestTypeId": "25", "serviceDeskId": "10",
        "createdDate": date(), "reporter": user(),
        "requestFieldValues": [
            {"fieldId": "summary", "label": "What do you need?", "value": "Request JSD help via REST"},
            {"fieldId": "description", "label": "Why?", "value": "A mouse",
             "renderedValue": {"html": "<p>A mouse</p>"}}
        ],
        "currentStatus": {"status": "Waiting for Support", "statusCategory": "NEW", "statusDate": date()},
        "actions": {"addComment": {"allowed": true}, "addParticipant": {"allowed": false}},
        "comments": page_of(&comment()),
        "_links": {
            "jiraRest": "https://your-domain.atlassian.net/rest/api/2/issue/107001",
            "web": "https://your-domain.atlassian.net/servicedesk/customer/portal/10/HELPDESK-1",
            "agent": "https://your-domain.atlassian.net/browse/HELPDESK-1",
            "self": "https://your-domain.atlassian.net/rest/servicedeskapi/request/107001"
        }
    })
}

fn sla() -> Value {
    json!({
        "name": "Time To Resolution",
        "completedCycles": [{
            "startTime": date(), "stopTime": date(), "breachTime": date(), "breached": true,
            "goalDuration": {"millis": 14_400_000, "friendly": "4h"},
            "elapsedTime": {"millis": 24_480_000, "friendly": "6h 48m"},
            "remainingTime": {"millis": -10_080_000, "friendly": "-2h 48m"}
        }],
        "ongoingCycle": {"startTime": date(), "breached": false, "paused": false,
                         "withinCalendarHours": true},
        "_links": {"self": "https://your-domain.atlassian.net/rest/servicedeskapi/request/107001/sla/10"}
    })
}

fn approval() -> Value {
    json!({
        "id": "1", "name": "Please approve this request", "finalDecision": "pending",
        "canAnswerApproval": true,
        "approvers": [{"approver": user(), "approverDecision": "pending"}],
        "createdDate": date(), "completedDate": date(),
        "_links": {"self": "https://your-domain.atlassian.net/rest/servicedeskapi/request/1/approval/1"}
    })
}

fn article() -> Value {
    json!({
        "title": "Stolen computer", "excerpt": "assuming your computer was stolen",
        "source": {"type": "confluence", "pageId": "8786177", "spaceKey": "IT"},
        "content": {"iframeSrc": "https://your-domain.atlassian.net/rest/servicedeskapi/knowledgebase/article/view/8786177"}
    })
}

/// Asserts that a call is refused here, and that nothing reached the mock.
macro_rules! refused {
    ($desk:ident => $call:expr) => {{
        let mock = JiraMock::start().await;
        let client = client_for(&mock);
        let $desk = client.service_management();
        let error = $call.await.expect_err("the call is refused");
        assert!(
            matches!(error, AtlassianError::Validation { .. }),
            "{error}"
        );
        assert!(mock.journal().await.is_empty(), "nothing is sent");
    }};
}

#[tokio::test]
async fn the_site_describes_itself() {
    let info = Call::new("GET", "/rest/servicedeskapi/info")
        .reply(json!({
            "version": "3.0.1", "platformVersion": "7.0.1", "buildDate": date(),
            "buildChangeSet": "2ea1a86d8ad5b0f5ec1c4f5d6c2c0ed0cd1ea9b5",
            "isLicensedForUse": true,
            "_links": {"self": "https://your-domain.atlassian.net/rest/servicedeskapi/info"}
        }))
        .check(|client| async move { client.service_management().get_info().await })
        .await;
    assert_eq!(info.version.as_deref(), Some("3.0.1"));
    assert_eq!(info.is_licensed_for_use, Some(true));
    assert_eq!(
        info.build_date.unwrap().epoch_millis,
        Some(1_444_360_920_000)
    );

    let page = Call::new("GET", "/rest/servicedeskapi/assets/workspace")
        .query(&[("limit", "50")])
        .reply(page_of(
            &json!({"workspaceId": "b5e6f8ea-6c34-4a9d-9e1b-0d0a3f7c5a11"}),
        ))
        .check(|client| async move {
            client
                .service_management()
                .list_assets_workspaces(&PageQuery::new().with_limit(50))
                .await
        })
        .await;
    assert!(page.values[0].workspace_id.starts_with("b5e6f8ea"));
}

#[tokio::test]
async fn service_desks_are_listed_page_by_page() {
    let page = Call::new("GET", "/rest/servicedeskapi/servicedesk")
        .query(&[("start", "1"), ("limit", "1")])
        .reply(page_of(&desk()))
        .check(|client| async move {
            client
                .service_management()
                .list_service_desks(&PageQuery::new().with_start(1).with_limit(1))
                .await
        })
        .await;
    assert_eq!(page.values[0].id, "10001");
    assert_eq!(page.values[0].project_key.as_deref(), Some("ITH"));
    assert_eq!(page.next_start(), Some(2));
    assert_eq!(page.next_cursor(), None);

    let desk = Call::new("GET", "/rest/servicedeskapi/servicedesk/projectKey:ITH")
        .reply(desk())
        .check(|client| async move {
            client
                .service_management()
                .get_service_desk("projectKey:ITH")
                .await
        })
        .await;
    assert_eq!(desk.project_name.as_deref(), Some("IT Help Desk"));
}

#[test]
fn a_list_ends_on_the_last_page_and_on_an_empty_one() {
    let page = |value: Value| serde_json::from_value::<ServicePage<Value>>(value).unwrap();

    let last = page(json!({"start": 4, "size": 2, "isLastPage": true, "values": [1, 2]}));
    assert_eq!(last.next_start(), None);
    let more = page(json!({"start": 4, "limit": 9, "isLastPage": false, "values": [1, 2]}));
    assert_eq!(more.next_start(), Some(6));
    let empty = page(json!({"start": 4, "isLastPage": false, "values": []}));
    assert_eq!(empty.next_start(), None);
    let null = page(json!({"values": null, "isLastPage": false}));
    assert_eq!(null.values.len(), 0);
    assert_eq!(null.next_start(), None);
}

#[test]
fn the_cursor_is_read_from_the_next_link() {
    let page = |next: &str, values: Value| {
        serde_json::from_value::<ServicePage<Value>>(json!({
            "isLastPage": false, "_links": {"next": next}, "values": values
        }))
        .unwrap()
    };
    let full =
        "https://x.atlassian.net/rest/servicedeskapi/knowledgebase/article?cursor=a%2Bb%3D&limit=1";
    assert_eq!(
        page(full, json!([1])).next_cursor().as_deref(),
        Some("a+b=")
    );
    let relative = "/rest/servicedeskapi/knowledgebase/article?limit=1&cursor=abc";
    assert_eq!(
        page(relative, json!([1])).next_cursor().as_deref(),
        Some("abc")
    );
    assert_eq!(page(relative, json!([])).next_cursor(), None);
    let mut last = page(relative, json!([1]));
    last.is_last_page = Some(true);
    assert_eq!(last.next_cursor(), None);
    assert_eq!(page("/x?cursor=", json!([1])).next_cursor(), None);
    assert_eq!(page("/x?start=1", json!([1])).next_cursor(), None);
}

#[tokio::test]
async fn customers_are_created_invited_and_revoked() {
    const STRICT: &[(&str, &str)] = &[("strictConflictStatusCode", "true")];
    let body = json!({"email": "fred@example.com", "displayName": "Fred F. User"});

    let (created, sent) = Call::new("POST", "/rest/servicedeskapi/customer")
        .query(STRICT)
        .body(body.clone())
        .reply(user())
        .exchange(|client| async move {
            client
                .service_management()
                .create_customer(
                    &CreateCustomer::new("fred@example.com").with_display_name("Fred F. User"),
                )
                .await
        })
        .await;
    assert_eq!(created.display_name.as_deref(), Some("Fred F. User"));
    assert_eq!(
        created.links.unwrap().avatar_urls["48x48"],
        "https://avatar-cdn.atlassian.com/9bc3?s=48&d=x"
    );
    assert_eq!(opt_in(&sent), None);

    let ((), sent) = Call::new(
        "POST",
        "/rest/servicedeskapi/servicedesk/10/customer/invite",
    )
    .query(STRICT)
    .body(body)
    .exchange(|client| async move {
        client
            .service_management()
            .invite_customer(
                "10",
                &CreateCustomer::new("fred@example.com").with_display_name("Fred F. User"),
            )
            .await
    })
    .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));

    Call::new(
        "PUT",
        "/rest/servicedeskapi/customer/user/qm:a713/revoke-portal-only-access",
    )
    .check(|client| async move {
        client
            .service_management()
            .revoke_portal_access("qm:a713")
            .await
    })
    .await;
}

#[tokio::test]
async fn the_customers_of_a_desk_are_listed_added_and_removed() {
    const PATH: &str = "/rest/servicedeskapi/servicedesk/10/customer";
    let accounts = json!({"accountIds": ["qm:1", "qm:2"]});

    let (page, sent) = Call::new("GET", PATH)
        .query(&[("query", "fred"), ("start", "0"), ("limit", "50")])
        .reply(page_of(&user()))
        .exchange(|client| async move {
            let query = CustomerQuery::new()
                .with_query("fred")
                .with_start(0)
                .with_limit(50);
            client
                .service_management()
                .list_customers("10", &query)
                .await
        })
        .await;
    assert_eq!(page.values[0].active, Some(true));
    assert_eq!(opt_in(&sent), Some("opt-in"));

    let ((), sent) = Call::new("POST", PATH)
        .body(accounts.clone())
        .exchange(|client| async move {
            client
                .service_management()
                .add_customers("10", &["qm:1", "qm:2"])
                .await
        })
        .await;
    assert_eq!(opt_in(&sent), None);

    let ((), sent) = Call::new("DELETE", PATH)
        .body(accounts)
        .exchange(|client| async move {
            client
                .service_management()
                .remove_customers("10", &["qm:1", "qm:2"])
                .await
        })
        .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));
}

#[tokio::test]
async fn a_list_of_no_accounts_is_refused() {
    refused!(desk => desk.add_customers("10", &[]));
    refused!(desk => desk.remove_customers("10", &[]));
    refused!(desk => desk.add_organization_users("1", &[]));
    refused!(desk => desk.remove_organization_users("1", &[]));
    refused!(desk => desk.add_participants("ITH-1", &[]));
    refused!(desk => desk.remove_participants("ITH-1", &[]));
}

#[tokio::test]
async fn organizations_are_listed_created_read_and_deleted() {
    let page = Call::new("GET", "/rest/servicedeskapi/organization")
        .query(&[("accountId", "qm:1"), ("start", "0"), ("limit", "50")])
        .reply(page_of(&organization()))
        .check(|client| async move {
            let query = OrganizationQuery::new()
                .with_account_id("qm:1")
                .with_start(0)
                .with_limit(50);
            client.service_management().list_organizations(&query).await
        })
        .await;
    assert_eq!(page.values[0].id, "1");
    assert_eq!(page.values[0].scim_managed, Some(false));

    // Atlassian writes the id as a string today; a number is read all the same.
    let mut numbered = organization();
    numbered["id"] = json!(1);
    let created = Call::new("POST", "/rest/servicedeskapi/organization")
        .body(json!({"name": "Charlie Cakes Franchises"}))
        .reply(numbered)
        .check(|client| async move {
            client
                .service_management()
                .create_organization("Charlie Cakes Franchises")
                .await
        })
        .await;
    assert_eq!(created.id, "1");

    let read = Call::new("GET", "/rest/servicedeskapi/organization/1")
        .reply(organization())
        .check(|client| async move { client.service_management().get_organization("1").await })
        .await;
    assert_eq!(read.name.as_deref(), Some("Charlie Cakes Franchises"));

    Call::new("DELETE", "/rest/servicedeskapi/organization/1")
        .check(|client| async move { client.service_management().delete_organization("1").await })
        .await;
}

#[tokio::test]
async fn organization_users_are_listed_added_and_removed() {
    const PATH: &str = "/rest/servicedeskapi/organization/1/user";
    let page = Call::new("GET", PATH)
        .reply(page_of(&user()))
        .check(|client| async move {
            client
                .service_management()
                .list_organization_users("1", &PageQuery::new())
                .await
        })
        .await;
    assert_eq!(page.values.len(), 1);

    Call::new("POST", PATH)
        .body(json!({"accountIds": ["qm:1"]}))
        .check(|client| async move {
            client
                .service_management()
                .add_organization_users("1", &["qm:1"])
                .await
        })
        .await;
    Call::new("DELETE", PATH)
        .body(json!({"accountIds": ["qm:1"]}))
        .check(|client| async move {
            client
                .service_management()
                .remove_organization_users("1", &["qm:1"])
                .await
        })
        .await;
}

#[tokio::test]
async fn organization_properties_are_stored_read_and_removed() {
    const PATH: &str = "/rest/servicedeskapi/organization/1/property/attributes";
    let keys = Call::new("GET", "/rest/servicedeskapi/organization/1/property")
        .reply(json!({"entityPropertyKeyBeans": [
            {"key": "attributes", "self": "/rest/servicedeskapi/organization/1/property/attributes"}
        ]}))
        .check(|client| async move {
            client
                .service_management()
                .list_organization_properties("1")
                .await
        })
        .await;
    assert_eq!(keys.keys[0].key, "attributes");

    let property = Call::new("GET", PATH)
        .reply(json!({"key": "attributes", "value": {"phone": "0800-1233456789"}}))
        .check(|client| async move {
            client
                .service_management()
                .get_organization_property("1", "attributes")
                .await
        })
        .await;
    assert_eq!(property.value.unwrap()["phone"], "0800-1233456789");

    Call::new("PUT", PATH)
        .body(json!({"phone": "1"}))
        .check(|client| async move {
            client
                .service_management()
                .set_organization_property("1", "attributes", &json!({"phone": "1"}))
                .await
        })
        .await;
    Call::new("DELETE", PATH)
        .check(|client| async move {
            client
                .service_management()
                .delete_organization_property("1", "attributes")
                .await
        })
        .await;
}

#[tokio::test]
async fn organizations_are_linked_to_a_desk_by_number() {
    const PATH: &str = "/rest/servicedeskapi/servicedesk/10/organization";
    let page = Call::new("GET", PATH)
        .query(&[("accountId", "qm:1")])
        .reply(page_of(&organization()))
        .check(|client| async move {
            client
                .service_management()
                .list_service_desk_organizations(
                    "10",
                    &OrganizationQuery::new().with_account_id("qm:1"),
                )
                .await
        })
        .await;
    assert_eq!(page.values[0].id, "1");

    Call::new("POST", PATH)
        .body(json!({"organizationId": 1}))
        .check(|client| async move {
            client
                .service_management()
                .add_service_desk_organization("10", "1")
                .await
        })
        .await;
    Call::new("DELETE", PATH)
        .body(json!({"organizationId": 1}))
        .check(|client| async move {
            client
                .service_management()
                .remove_service_desk_organization("10", "1")
                .await
        })
        .await;
    refused!(desk => desk.add_service_desk_organization("10", "Charlie"));
    refused!(desk => desk.remove_service_desk_organization("10", ""));
}

#[tokio::test]
async fn queues_are_listed_with_their_issues() {
    let queue = json!({
        "id": "10", "name": "Unassigned issues",
        "jql": "project = SD AND assignee is EMPTY AND resolution = Unresolved",
        "fields": ["issuetype", "issuekey", "summary"], "issueCount": 10,
        "_links": {"self": "https://your-domain.atlassian.net/rest/servicedeskapi/servicedesk/1/queue/10"}
    });
    let page = Call::new("GET", "/rest/servicedeskapi/servicedesk/1/queue")
        .query(&[("includeCount", "true"), ("start", "0"), ("limit", "50")])
        .reply(page_of(&queue))
        .check(|client| async move {
            let query = QueueQuery::new()
                .with_include_count(true)
                .with_start(0)
                .with_limit(50);
            client.service_management().list_queues("1", &query).await
        })
        .await;
    assert_eq!(page.values[0].issue_count, Some(10));

    let queue = Call::new("GET", "/rest/servicedeskapi/servicedesk/1/queue/10")
        .query(&[("includeCount", "false")])
        .reply(queue)
        .check(|client| async move {
            client
                .service_management()
                .get_queue("1", "10", false)
                .await
        })
        .await;
    assert_eq!(queue.fields, ["issuetype", "issuekey", "summary"]);

    let issues = Call::new("GET", "/rest/servicedeskapi/servicedesk/1/queue/10/issue")
        .query(&[("start", "1")])
        .reply(page_of(&json!({
            "id": "10000", "key": "SD-1",
            "self": "https://your-domain.atlassian.net/rest/api/2/issue/10000",
            "fields": {"summary": "My keyboard is broken", "customfield_1": null}
        })))
        .check(|client| async move {
            client
                .service_management()
                .list_queue_issues("1", "10", &PageQuery::new().with_start(1))
                .await
        })
        .await;
    assert_eq!(issues.values[0].key, "SD-1");
    assert_eq!(issues.values[0].fields["summary"], "My keyboard is broken");
}

#[tokio::test]
async fn request_types_are_listed_for_a_desk_and_for_the_site() {
    let (page, sent) = Call::new("GET", "/rest/servicedeskapi/servicedesk/28/requesttype")
        .query(&[
            ("searchQuery", "help"),
            ("groupId", "12"),
            ("includeHiddenRequestTypesInSearch", "true"),
            ("restrictionStatus", "open"),
            ("expand", "field"),
            ("start", "0"),
            ("limit", "50"),
        ])
        .reply(page_of(&request_type()))
        .exchange(|client| async move {
            let query = RequestTypeQuery::new()
                .with_search_query("help")
                .with_group_id("12")
                .with_include_hidden_request_types_in_search(true)
                .with_restriction_status("open")
                .with_expand(["field"])
                .with_start(0)
                .with_limit(50);
            client
                .service_management()
                .list_request_types("28", &query)
                .await
        })
        .await;
    assert_eq!(page.values[0].group_ids, ["12"]);
    assert_eq!(opt_in(&sent), None);

    let (_, sent) = Call::new("GET", "/rest/servicedeskapi/requesttype")
        .query(&[
            ("searchQuery", "help"),
            ("serviceDeskId", "28"),
            ("serviceDeskId", "29"),
            ("includeHiddenRequestTypesInSearch", "false"),
            ("restrictionStatus", "restricted"),
            ("expand", "field"),
            ("start", "0"),
            ("limit", "50"),
        ])
        .reply(page_of(&request_type()))
        .exchange(|client| async move {
            let query = AllRequestTypesQuery::new()
                .with_search_query("help")
                .with_service_desk_ids(["28", "29"])
                .with_include_hidden_request_types_in_search(false)
                .with_restriction_status("restricted")
                .with_expand(["field"])
                .with_start(0)
                .with_limit(50);
            client
                .service_management()
                .list_all_request_types(&query)
                .await
        })
        .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));
}

#[tokio::test]
async fn a_request_type_is_created_read_and_deleted() {
    const PATH: &str = "/rest/servicedeskapi/servicedesk/28/requesttype/11001";
    let read = Call::new("GET", PATH)
        .query(&[("expand", "field")])
        .reply(request_type())
        .check(|client| async move {
            client
                .service_management()
                .get_request_type("28", "11001", &["field"])
                .await
        })
        .await;
    assert_eq!(read.restriction_status.as_deref(), Some("OPEN"));
    assert_eq!(
        read.icon.unwrap().links.unwrap().icon_urls["48x48"],
        "https://x.example/icon.png"
    );
    let field = &read.fields.unwrap().request_type_fields[0];
    assert_eq!(
        field.valid_values[0].children[0].label.as_deref(),
        Some("Two")
    );

    let (_, sent) = Call::new("POST", "/rest/servicedeskapi/servicedesk/28/requesttype")
        .body(json!({
            "issueTypeId": "12345", "name": "Get IT Help",
            "description": "Get IT Help", "helpText": "Please tell us clearly the problem."
        }))
        .reply(request_type())
        .exchange(|client| async move {
            let request_type = CreateRequestType::new("12345", "Get IT Help")
                .with_description("Get IT Help")
                .with_help_text("Please tell us clearly the problem.");
            client
                .service_management()
                .create_request_type("28", &request_type)
                .await
        })
        .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));

    let ((), sent) = Call::new("DELETE", PATH)
        .exchange(|client| async move {
            client
                .service_management()
                .delete_request_type("28", "11001")
                .await
        })
        .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));
}

#[tokio::test]
async fn request_type_fields_groups_and_permissions_are_read() {
    const FIELDS: &str = "/rest/servicedeskapi/servicedesk/28/requesttype/11001/field";
    let fields = Call::new("GET", FIELDS)
        .query(&[("expand", "hiddenFields")])
        .reply(request_type()["fields"].clone())
        .check(|client| async move {
            client
                .service_management()
                .get_request_type_fields("28", "11001", true)
                .await
        })
        .await;
    assert_eq!(fields.can_raise_on_behalf_of, Some(true));
    assert_eq!(fields.request_type_fields[0].field_id, "customfield_10000");

    let fields = Call::new("GET", FIELDS)
        .reply(json!({"requestTypeFields": null}))
        .check(|client| async move {
            client
                .service_management()
                .get_request_type_fields("28", "11001", false)
                .await
        })
        .await;
    assert_eq!(fields.request_type_fields.len(), 0);

    let groups = Call::new(
        "GET",
        "/rest/servicedeskapi/servicedesk/28/requesttypegroup",
    )
    .query(&[("limit", "5")])
    .reply(page_of(&json!({"id": "12", "name": "Fix a problem"})))
    .check(|client| async move {
        client
            .service_management()
            .list_request_type_groups("28", &PageQuery::new().with_limit(5))
            .await
    })
    .await;
    assert_eq!(groups.values[0].name.as_deref(), Some("Fix a problem"));

    let (found, sent) = Call::new(
        "POST",
        "/rest/servicedeskapi/servicedesk/28/requesttype/permissions/check",
    )
    .body(json!({
        "requestTypeIds": [2154, 2155],
        "permissions": ["canCreateRequest", "canAdminister"],
        "accountId": "qm:1"
    }))
    .reply(json!({"canAdminister": [2154], "canCreateRequest": [2154, 2155]}))
    .exchange(|client| async move {
        let check = CheckRequestTypePermissions::new([2154, 2155])
            .with_permissions(["canCreateRequest", "canAdminister"])
            .with_account_id("qm:1");
        client
            .service_management()
            .check_request_type_permissions("28", &check)
            .await
    })
    .await;
    assert_eq!(found.can_administer, [2154]);
    assert_eq!(found.can_create_request, [2154, 2155]);
    assert_eq!(opt_in(&sent), Some("opt-in"));
}

#[tokio::test]
async fn request_type_properties_opt_in_to_the_experimental_api() {
    const PATH: &str = "/rest/servicedeskapi/servicedesk/28/requesttype/1/property/attributes";
    let (keys, sent) = Call::new(
        "GET",
        "/rest/servicedeskapi/servicedesk/28/requesttype/1/property",
    )
    // The other name the envelope goes by.
    .reply(json!({"keys": [{"key": "attributes"}]}))
    .exchange(|client| async move {
        client
            .service_management()
            .list_request_type_properties("28", "1")
            .await
    })
    .await;
    assert_eq!(keys.keys[0].key, "attributes");
    assert_eq!(opt_in(&sent), Some("opt-in"));

    let (property, sent) = Call::new("GET", PATH)
        .reply(json!({"key": "attributes", "value": 7}))
        .exchange(|client| async move {
            client
                .service_management()
                .get_request_type_property("28", "1", "attributes")
                .await
        })
        .await;
    assert_eq!(property.value, Some(json!(7)));
    assert_eq!(opt_in(&sent), Some("opt-in"));

    let ((), sent) = Call::new("PUT", PATH)
        .body(json!([1, 2]))
        .exchange(|client| async move {
            client
                .service_management()
                .set_request_type_property("28", "1", "attributes", &json!([1, 2]))
                .await
        })
        .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));

    let ((), sent) = Call::new("DELETE", PATH)
        .exchange(|client| async move {
            client
                .service_management()
                .delete_request_type_property("28", "1", "attributes")
                .await
        })
        .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));
}

#[tokio::test]
async fn requests_are_listed_across_service_desks() {
    let page = Call::new("GET", "/rest/servicedeskapi/request")
        .query(&[
            ("searchTerm", "mouse"),
            ("requestOwnership", "ORGANIZATION"),
            ("requestOwnership", "APPROVER"),
            ("requestStatus", "OPEN_REQUESTS"),
            ("approvalStatus", "MY_PENDING_APPROVAL"),
            ("organizationId", "1"),
            ("serviceDeskIds", "10,11"),
            ("expand", "comment,action"),
            ("start", "0"),
            ("limit", "50"),
        ])
        .reply(page_of(&customer_request()))
        .check(|client| async move {
            let query = RequestQuery::new()
                .with_search_term("mouse")
                .with_request_ownership(["ORGANIZATION", "APPROVER"])
                .with_request_status("OPEN_REQUESTS")
                .with_approval_status("MY_PENDING_APPROVAL")
                .with_organization_id("1")
                .with_service_desk_ids(["10", "11"])
                .with_expand(["comment", "action"])
                .with_start(0)
                .with_limit(50);
            client.service_management().list_requests(&query).await
        })
        .await;
    let request = &page.values[0];
    assert_eq!(request.issue_key, "HELPDESK-1");
    let actions = request.actions.as_ref().unwrap();
    assert_eq!(actions.add_comment.as_ref().unwrap().allowed, Some(true));
    assert_eq!(request.comments.as_ref().unwrap().values[0].id, "1000");
    assert_eq!(page.next_start(), Some(2));
}

#[tokio::test]
async fn one_request_type_can_be_listed_for_one_desk() {
    Call::new("GET", "/rest/servicedeskapi/request")
        .query(&[("serviceDeskId", "10"), ("requestTypeId", "25")])
        .reply(page_of(&customer_request()))
        .check(|client| async move {
            let query = RequestQuery::new()
                .with_service_desk_id("10")
                .with_request_type_id("25");
            client.service_management().list_requests(&query).await
        })
        .await;
    Call::new("GET", "/rest/servicedeskapi/request")
        .query(&[("serviceDeskIds", "10"), ("requestTypeId", "25")])
        .reply(page_of(&customer_request()))
        .check(|client| async move {
            let query = RequestQuery::new()
                .with_service_desk_ids(["10"])
                .with_request_type_id("25");
            client.service_management().list_requests(&query).await
        })
        .await;
}

#[tokio::test]
async fn a_request_list_jira_would_refuse_is_not_sent() {
    let many = (0..=MAX_SERVICE_DESKS_PER_QUERY).map(|id| id.to_string());
    let too_many = RequestQuery::new().with_service_desk_ids(many);
    refused!(desk => desk.list_requests(&too_many));
    let both = RequestQuery::new()
        .with_service_desk_id("10")
        .with_service_desk_ids(["11"]);
    refused!(desk => desk.list_requests(&both));
    let no_desk = RequestQuery::new().with_request_type_id("25");
    refused!(desk => desk.list_requests(&no_desk));
    let two_desks = RequestQuery::new()
        .with_request_type_id("25")
        .with_service_desk_ids(["10", "11"]);
    refused!(desk => desk.list_requests(&two_desks));
}

#[tokio::test]
async fn as_many_desks_as_jira_allows_are_sent() {
    let mock = JiraMock::start().await;
    let reply = json!({"values": [], "isLastPage": true});
    mock.stub(
        "GET",
        "/rest/servicedeskapi/request",
        Step::json(200, &reply),
    )
    .await;
    let desks = (0..MAX_SERVICE_DESKS_PER_QUERY).map(|id| id.to_string());
    let query = RequestQuery::new().with_service_desk_ids(desks);
    let page = client_for(&mock)
        .service_management()
        .list_requests(&query)
        .await
        .unwrap();
    assert_eq!(page.next_start(), None);
}

#[tokio::test]
async fn a_request_is_raised_and_read() {
    let raised = Call::new("POST", "/rest/servicedeskapi/request")
        .body(json!({
            "serviceDeskId": "10", "requestTypeId": "25",
            "requestFieldValues": {"summary": "Request JSD help via REST", "priority": {"id": "3"}},
            "requestParticipants": ["qm:1"], "raiseOnBehalfOf": "qm:2", "channel": "slack",
            "form": {"answers": {
                "1": {"text": "Answer to a text form field"},
                "2": {"date": "2023-07-06", "time": "14:35"},
                "3": {"choices": ["5"], "users": ["qm:3"], "files": ["temp123"]}
            }}
        }))
        .reply(customer_request())
        .check(|client| async move {
            let form = RequestForm::new()
                .with_answer(
                    "1",
                    FormAnswer::new().with_text("Answer to a text form field"),
                )
                .with_answer(
                    "2",
                    FormAnswer::new().with_date("2023-07-06").with_time("14:35"),
                )
                .with_answer(
                    "3",
                    FormAnswer::new()
                        .with_choices(["5"])
                        .with_users(["qm:3"])
                        .with_files(["temp123"]),
                );
            let request = CreateCustomerRequest::new("10", "25")
                .with_field("summary", "Request JSD help via REST")
                .with_field("priority", json!({"id": "3"}))
                .with_request_participants(["qm:1"])
                .with_raise_on_behalf_of("qm:2")
                .with_channel("slack")
                .with_form(form);
            client.service_management().create_request(&request).await
        })
        .await;
    assert_eq!(raised.issue_id, "107001");
    assert_eq!(
        raised.current_status.unwrap().status_category.as_deref(),
        Some("NEW")
    );
    assert!(raised.request_field_values[1].rendered_value.is_some());

    let read = Call::new("GET", "/rest/servicedeskapi/request/HELPDESK-1")
        .query(&[("expand", "participant,sla")])
        .reply(customer_request())
        .check(|client| async move {
            client
                .service_management()
                .get_request("HELPDESK-1", &["participant", "sla"])
                .await
        })
        .await;
    assert_eq!(
        read.links.unwrap().agent.as_deref(),
        Some("https://your-domain.atlassian.net/browse/HELPDESK-1")
    );
}

#[tokio::test]
async fn rich_text_marks_the_whole_request() {
    let document = serde_json::to_value(text_to_adf("A mouse")).unwrap();
    Call::new("POST", "/rest/servicedeskapi/request")
        .body(json!({
            "serviceDeskId": "10", "requestTypeId": "25", "isAdfRequest": true,
            "requestFieldValues": {"description": document},
            "form": {"answers": {"1": {"adf": document}}}
        }))
        .reply(customer_request())
        .check(|client| async move {
            let answer = FormAnswer::new().with_adf(text_to_adf("A mouse"));
            let request = CreateCustomerRequest::new("10", "25")
                .with_rich_text_field("description", "A mouse")?
                .with_form(RequestForm::new().with_answer("1", answer));
            client.service_management().create_request(&request).await
        })
        .await;
}

#[tokio::test]
async fn a_request_is_checked_without_being_raised() {
    const PATH: &str = "/rest/servicedeskapi/request/validate";
    let checked = Call::new("POST", PATH)
        .body(json!({"serviceDeskId": "10", "requestTypeId": "25"}))
        .reply(json!({"valid": true, "errorMessages": [], "fieldErrors": null, "formErrors": []}))
        .check(|client| async move {
            client
                .service_management()
                .validate_request(&CreateCustomerRequest::new("10", "25"))
                .await
        })
        .await;
    assert_eq!(checked.valid, Some(true));
    assert_eq!(checked.field_errors.len(), 0);

    let mock = JiraMock::start().await;
    let reply = json!({
        "valid": false, "reasonKey": "sd.validation.failed",
        "fieldErrors": [{"field": "summary", "message": "You must specify a summary."}]
    });
    mock.stub("POST", PATH, Step::json(400, &reply)).await;
    let error = client_for(&mock)
        .service_management()
        .validate_request(&CreateCustomerRequest::new("10", "25"))
        .await
        .unwrap_err();
    assert_eq!(error.status_code(), Some(400), "{error}");
}

#[tokio::test]
async fn comments_are_listed_read_and_written() {
    const PATH: &str = "/rest/servicedeskapi/request/ITH-1/comment";
    let page = Call::new("GET", PATH)
        .query(&[
            ("public", "true"),
            ("internal", "false"),
            ("expand", "attachment,renderedBody"),
            ("start", "0"),
            ("limit", "50"),
        ])
        .reply(page_of(&comment()))
        .check(|client| async move {
            let query = CommentQuery::new()
                .with_public(true)
                .with_internal(false)
                .with_expand(["attachment", "renderedBody"])
                .with_start(0)
                .with_limit(50);
            client
                .service_management()
                .list_comments("ITH-1", &query)
                .await
        })
        .await;
    let body = page.values[0].rendered_body.as_ref().unwrap();
    assert_eq!(body.html.as_deref(), Some("<p>Hello there</p>"));

    let read = Call::new("GET", "/rest/servicedeskapi/request/ITH-1/comment/1000")
        .reply(comment())
        .check(|client| async move {
            client
                .service_management()
                .get_comment("ITH-1", "1000", &[])
                .await
        })
        .await;
    assert_eq!(read.body.as_deref(), Some("Hello there"));

    for (visibility, public) in [
        (CommentVisibility::Public, true),
        (CommentVisibility::Internal, false),
    ] {
        Call::new("POST", PATH)
            .body(json!({"body": "Hello there", "public": public}))
            .reply(comment())
            .check(|client| async move {
                client
                    .service_management()
                    .create_comment("ITH-1", "Hello there", visibility)
                    .await
            })
            .await;
    }

    let (files, sent) = Call::new(
        "GET",
        "/rest/servicedeskapi/request/ITH-1/comment/1000/attachment",
    )
    .query(&[("limit", "5")])
    .reply(page_of(&attachment()))
    .exchange(|client| async move {
        client
            .service_management()
            .list_comment_attachments("ITH-1", "1000", &PageQuery::new().with_limit(5))
            .await
    })
    .await;
    assert_eq!(files.values[0].size, Some(23123));
    assert_eq!(opt_in(&sent), Some("opt-in"));
}

#[tokio::test]
async fn attachments_are_listed_and_downloaded() {
    const PATH: &str = "/rest/servicedeskapi/request/ITH-1/attachment";
    // Atlassian marks the page as required, so one is sent either way.
    let page = Call::new("GET", PATH)
        .query(&[("start", "0"), ("limit", "50")])
        .reply(page_of(&attachment()))
        .check(|client| async move {
            client
                .service_management()
                .list_attachments("ITH-1", &PageQuery::new())
                .await
        })
        .await;
    assert_eq!(page.values[0].id(), Some("10000"));
    Call::new("GET", PATH)
        .query(&[("start", "1"), ("limit", "1")])
        .reply(page_of(&attachment()))
        .check(|client| async move {
            client
                .service_management()
                .list_attachments("ITH-1", &PageQuery::new().with_start(1).with_limit(1))
                .await
        })
        .await;

    let mock = JiraMock::start().await;
    for (path, bytes) in [
        ("/attachment/10000", b"file".as_slice()),
        ("/attachment/10000/thumbnail", b"thumb".as_slice()),
    ] {
        let path = format!("/rest/servicedeskapi/request/ITH-1{path}");
        mock.stub("GET", &path, Step::raw(200, bytes, "image/png"))
            .await;
    }
    let client = client_for(&mock);
    let desk = client.service_management();
    let file = desk.get_attachment_content("ITH-1", "10000").await.unwrap();
    assert_eq!(file, b"file");
    let file = desk
        .get_attachment_thumbnail("ITH-1", "10000")
        .await
        .unwrap();
    assert_eq!(file, b"thumb");
}

#[test]
fn an_attachment_without_a_usable_link_has_no_id() {
    for links in [
        json!(null),
        json!({}),
        json!({"jiraRest": "https://x.atlassian.net/rest/api/2/attachment/"}),
        json!({"jiraRest": "https://x.atlassian.net/rest/api/2/attachment/../10"}),
        json!({"jiraRest": "https://x.atlassian.net/10000"}),
    ] {
        let file: RequestAttachment = serde_json::from_value(json!({"_links": links})).unwrap();
        assert_eq!(file.id(), None, "{links}");
    }
}

#[tokio::test]
async fn files_are_uploaded_and_then_attached() {
    let (uploaded, sent) = Call::new(
        "POST",
        "/rest/servicedeskapi/servicedesk/10/attachTemporaryFile",
    )
    .reply(json!({"temporaryAttachments": [
        {"temporaryAttachmentId": "temp8186986881700442965", "fileName": "atlassian.png"},
        {"temporaryAttachmentId": "temp3120455163117795918", "fileName": "notes.txt"}
    ]}))
    .exchange(|client| async move {
        let files = vec![
            UploadFile::new("atlassian.png", b"first file".as_slice()),
            UploadFile::new("notes.txt", "second file"),
        ];
        client
            .service_management()
            .attach_temporary_files("10", files)
            .await
    })
    .await;
    let form = sent.body_text();
    assert_eq!(form.matches("name=\"file\"").count(), 2, "{form}");
    assert!(form.contains("filename=\"atlassian.png\""), "{form}");
    assert!(form.contains("first file"), "{form}");
    assert!(form.contains("filename=\"notes.txt\""), "{form}");
    assert!(form.contains("second file"), "{form}");
    let header = |wanted: &str| {
        sent.headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.clone())
    };
    assert_eq!(header("x-atlassian-token").as_deref(), Some("no-check"));
    assert_eq!(opt_in(&sent), Some("opt-in"));

    let attached = Call::new("POST", "/rest/servicedeskapi/request/ITH-1/attachment")
        .body(json!({
            "temporaryAttachmentIds": ["temp8186986881700442965", "temp3120455163117795918"],
            "public": true,
            "additionalComment": {"body": "Please find the screenshot attached."}
        }))
        .reply(json!({"comment": comment(), "attachments": page_of(&attachment())}))
        .check(|client| async move {
            let files = AttachFiles::from_uploads(&uploaded, CommentVisibility::Public)
                .with_comment("Please find the screenshot attached.");
            client
                .service_management()
                .attach_files("ITH-1", &files)
                .await
        })
        .await;
    assert_eq!(attached.comment.unwrap().id, "1000");
    assert_eq!(attached.attachments.unwrap().values.len(), 1);

    Call::new("POST", "/rest/servicedeskapi/request/ITH-1/attachment")
        .body(json!({"temporaryAttachmentIds": ["temp1"], "public": false}))
        .reply(json!({}))
        .check(|client| async move {
            client
                .service_management()
                .attach_files(
                    "ITH-1",
                    &AttachFiles::new(["temp1"], CommentVisibility::Internal),
                )
                .await
        })
        .await;
}

#[tokio::test]
async fn an_upload_needs_a_file_and_an_attachment_an_id() {
    refused!(desk => desk.attach_temporary_files("10", Vec::new()));
    let none = AttachFiles::new(Vec::<String>::new(), CommentVisibility::Public);
    refused!(desk => desk.attach_files("ITH-1", &none));
}

#[tokio::test]
async fn a_file_is_read_under_its_own_name() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = folder.join("Cargo.toml");
    assert_eq!(
        UploadFile::read(&path).await.unwrap(),
        UploadFile::new("Cargo.toml", std::fs::read(&path).unwrap())
    );
    let missing = UploadFile::read(folder.join("missing.txt")).await;
    assert!(
        matches!(missing, Err(AtlassianError::Io { .. })),
        "{missing:?}"
    );
    let unnamed = UploadFile::read("/").await;
    assert!(
        matches!(unnamed, Err(AtlassianError::Validation { .. })),
        "{unnamed:?}"
    );
}

#[tokio::test]
async fn participants_are_listed_added_and_removed() {
    const PATH: &str = "/rest/servicedeskapi/request/ITH-1/participant";
    let body = json!({"accountIds": ["qm:1"]});
    Call::new("GET", PATH)
        .query(&[("start", "0")])
        .reply(page_of(&user()))
        .check(|client| async move {
            client
                .service_management()
                .list_participants("ITH-1", &PageQuery::new().with_start(0))
                .await
        })
        .await;
    let page = Call::new("POST", PATH)
        .body(body.clone())
        .reply(page_of(&user()))
        .check(|client| async move {
            client
                .service_management()
                .add_participants("ITH-1", &["qm:1"])
                .await
        })
        .await;
    assert_eq!(page.values[0].display_name.as_deref(), Some("Fred F. User"));
    let page = Call::new("DELETE", PATH)
        .body(body)
        .reply(json!({"values": [], "isLastPage": true, "start": 0}))
        .check(|client| async move {
            client
                .service_management()
                .remove_participants("ITH-1", &["qm:1"])
                .await
        })
        .await;
    assert_eq!(page.values.len(), 0);
}

#[tokio::test]
async fn slas_and_statuses_are_read() {
    let page = Call::new("GET", "/rest/servicedeskapi/request/ITH-1/sla")
        .reply(page_of(&sla()))
        .check(|client| async move {
            client
                .service_management()
                .list_slas("ITH-1", &PageQuery::new())
                .await
        })
        .await;
    let cycle = &page.values[0].completed_cycles[0];
    assert_eq!(cycle.breached, Some(true));
    let left = cycle.remaining_time.as_ref().unwrap();
    assert_eq!(left.millis, Some(-10_080_000));

    let one = Call::new("GET", "/rest/servicedeskapi/request/ITH-1/sla/10")
        .reply(sla())
        .check(|client| async move { client.service_management().get_sla("ITH-1", "10").await })
        .await;
    assert_eq!(one.id, None);
    assert_eq!(one.ongoing_cycle.unwrap().within_calendar_hours, Some(true));

    let page = Call::new("GET", "/rest/servicedeskapi/request/ITH-1/status")
        .query(&[("limit", "1")])
        .reply(page_of(
            &json!({"status": "Resolved", "statusCategory": "DONE", "statusDate": date()}),
        ))
        .check(|client| async move {
            client
                .service_management()
                .list_statuses("ITH-1", &PageQuery::new().with_limit(1))
                .await
        })
        .await;
    assert_eq!(page.values[0].status_category.as_deref(), Some("DONE"));
}

#[tokio::test]
async fn a_customer_step_is_taken_with_or_without_a_comment() {
    const PATH: &str = "/rest/servicedeskapi/request/ITH-1/transition";
    let page = Call::new("GET", PATH)
        .reply(page_of(&json!({"id": "1", "name": "Resolve"})))
        .check(|client| async move {
            client
                .service_management()
                .list_transitions("ITH-1", &PageQuery::new())
                .await
        })
        .await;
    assert_eq!(page.values[0].name.as_deref(), Some("Resolve"));

    Call::new("POST", PATH)
        .body(json!({"id": "1", "additionalComment": {"body": "I have fixed the problem."}}))
        .check(|client| async move {
            client
                .service_management()
                .transition_request("ITH-1", "1", Some("I have fixed the problem."))
                .await
        })
        .await;
    Call::new("POST", PATH)
        .body(json!({"id": "1"}))
        .check(|client| async move {
            client
                .service_management()
                .transition_request("ITH-1", "1", None)
                .await
        })
        .await;
}

#[tokio::test]
async fn approvals_are_listed_read_and_answered() {
    const PATH: &str = "/rest/servicedeskapi/request/ITH-1/approval/1";
    let page = Call::new("GET", "/rest/servicedeskapi/request/ITH-1/approval")
        .reply(page_of(&approval()))
        .check(|client| async move {
            client
                .service_management()
                .list_approvals("ITH-1", &PageQuery::new())
                .await
        })
        .await;
    assert_eq!(page.values[0].can_answer_approval, Some(true));

    let read = Call::new("GET", PATH)
        .reply(approval())
        .check(|client| async move { client.service_management().get_approval("ITH-1", "1").await })
        .await;
    assert_eq!(
        read.approvers[0].approver_decision.as_deref(),
        Some("pending")
    );

    for (decision, word) in [
        (ApprovalDecision::Approve, "approve"),
        (ApprovalDecision::Decline, "decline"),
    ] {
        Call::new("POST", PATH)
            .body(json!({"decision": word}))
            .reply(approval())
            .check(|client| async move {
                client
                    .service_management()
                    .answer_approval("ITH-1", "1", decision)
                    .await
            })
            .await;
    }
}

#[tokio::test]
async fn the_caller_subscribes_and_unsubscribes() {
    const PATH: &str = "/rest/servicedeskapi/request/ITH-1/notification";
    let state = Call::new("GET", PATH)
        .reply(json!({"subscribed": true}))
        .check(|client| async move { client.service_management().get_subscription("ITH-1").await })
        .await;
    assert!(state.subscribed);
    Call::new("PUT", PATH)
        .check(|client| async move { client.service_management().subscribe("ITH-1").await })
        .await;
    Call::new("DELETE", PATH)
        .check(|client| async move { client.service_management().unsubscribe("ITH-1").await })
        .await;
}

#[tokio::test]
async fn feedback_is_given_read_and_deleted() {
    const PATH: &str = "/rest/servicedeskapi/request/ITH-1/feedback";
    let feedback = json!({"type": "csat", "rating": 4, "comment": {"body": "Great work!"}});

    let (read, sent) = Call::new("GET", PATH)
        .reply(feedback.clone())
        .exchange(|client| async move { client.service_management().get_feedback("ITH-1").await })
        .await;
    assert_eq!(read.rating, Some(4));
    assert_eq!(read.comment.unwrap().body.as_deref(), Some("Great work!"));
    assert_eq!(opt_in(&sent), Some("opt-in"));

    let (_, sent) = Call::new("POST", PATH)
        .body(feedback)
        .reply(json!({"type": "csat", "rating": 4, "comment": {"body": "Great work!"}}))
        .exchange(|client| async move {
            client
                .service_management()
                .submit_feedback("ITH-1", 4, Some("Great work!"))
                .await
        })
        .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));

    Call::new("POST", PATH)
        .body(json!({"type": "csat", "rating": 5}))
        .reply(json!({"type": "csat", "rating": 5}))
        .check(|client| async move {
            client
                .service_management()
                .submit_feedback("ITH-1", 5, None)
                .await
        })
        .await;

    let ((), sent) = Call::new("DELETE", PATH)
        .exchange(
            |client| async move { client.service_management().delete_feedback("ITH-1").await },
        )
        .await;
    assert_eq!(opt_in(&sent), Some("opt-in"));

    refused!(desk => desk.submit_feedback("ITH-1", 0, None));
    refused!(desk => desk.submit_feedback("ITH-1", 6, Some("Too good")));
}

#[tokio::test]
async fn the_knowledge_base_is_searched_by_cursor() {
    let mut reply = page_of(&article());
    reply["_links"]["next"] =
        json!("https://x.atlassian.net/rest/servicedeskapi/knowledgebase/article?cursor=abc");
    let page = Call::new("GET", "/rest/servicedeskapi/knowledgebase/article")
        .query(&[("query", "stolen laptop"), ("highlight", "false")])
        .reply(reply)
        .check(|client| async move {
            client
                .service_management()
                .search_articles("stolen laptop", &ArticleQuery::new())
                .await
        })
        .await;
    assert_eq!(page.next_cursor().as_deref(), Some("abc"));
    let source = page.values[0].source.as_ref().unwrap();
    assert_eq!(source.page_id.as_deref(), Some("8786177"));
    assert_eq!(source.source_type.as_deref(), Some("confluence"));

    Call::new(
        "GET",
        "/rest/servicedeskapi/servicedesk/10/knowledgebase/article",
    )
    .query(&[
        ("query", "stolen"),
        ("highlight", "true"),
        ("cursor", "abc"),
        ("prev", "false"),
        ("start", "0"),
        ("limit", "5"),
    ])
    .reply(page_of(&article()))
    .check(|client| async move {
        let query = ArticleQuery::new()
            .with_highlight(true)
            .with_cursor("abc")
            .with_prev(false)
            .with_start(0)
            .with_limit(5);
        client
            .service_management()
            .search_service_desk_articles("10", "stolen", &query)
            .await
    })
    .await;

    let mock = JiraMock::start().await;
    mock.stub(
        "GET",
        "/rest/servicedeskapi/knowledgebase/article/view/8786177",
        Step::raw(200, b"<html></html>", "text/html"),
    )
    .await;
    let body = client_for(&mock)
        .service_management()
        .view_article("8786177")
        .await
        .unwrap();
    assert_eq!(body, b"<html></html>");
}

/// JSDCLOUD-9358: a list can ignore the offset and serve its first page again.
#[tokio::test]
async fn a_list_that_ignores_the_offset_is_an_error() {
    let mock = JiraMock::start().await;
    let first = json!({"start": 0, "limit": 1, "isLastPage": false, "values": [attachment()]});
    mock.stub(
        "GET",
        "/rest/servicedeskapi/request/ITH-1/attachment",
        Step::json(200, &first),
    )
    .await;
    let client = common::client_for(&mock);
    let desk = client.service_management();

    let page = desk.list_attachments("ITH-1", &PageQuery::new()).await;
    let start = page.expect("a page").next_start().expect("an offset");
    let next = PageQuery::new().with_start(start);
    let error = desk.list_attachments("ITH-1", &next).await;

    let error = error.expect_err("the list is stuck");
    assert!(error.to_string().contains("did not advance"), "{error}");
}

#[tokio::test]
async fn a_form_answer_that_breaks_the_nesting_rules_is_not_sent() {
    let mock = JiraMock::start().await;
    let client = common::client_for(&mock);
    let broken = AdfDocument::new([AdfBlock::heading_text(0, "level zero")]);
    let form = RequestForm::new().with_answer("1", FormAnswer::new().with_adf(broken));
    let request = CreateCustomerRequest::new("10", "25").with_form(form);

    let desk = client.service_management();
    let raised = desk.create_request(&request).await;
    let checked = desk.validate_request(&request).await;

    for error in [raised.expect_err("raised"), checked.expect_err("checked")] {
        assert!(
            matches!(error, AtlassianError::Validation { .. }),
            "{error}"
        );
    }
    assert!(mock.journal().await.is_empty());
}
