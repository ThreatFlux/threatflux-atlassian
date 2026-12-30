//! One client, several products: create-screen fields, active sprints and a raw call.
//!
//! Set `JIRA_URL`, `JIRA_USERNAME` and `JIRA_API_TOKEN`, and pass a project key.
//! Only reads are made.

use threatflux_atlassian_sdk::agile::{BoardQuery, SprintQuery};
use threatflux_atlassian_sdk::{ApiRequest, AtlassianClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let project = std::env::args().nth(1).ok_or("pass a project key")?;
    let client = AtlassianClient::from_env()?;

    // Jira v3: what an issue needs before it can be created.
    let v3 = client.v3();
    let mut types_from = Some(0);
    while let Some(start) = types_from {
        let types = v3.list_create_issue_types(&project, start).await?;
        types_from = types.next_start_at();
        for issue_type in types.issue_types {
            let mut required = Vec::new();
            let mut fields_from = Some(0);
            while let Some(start) = fields_from {
                let page = v3
                    .list_create_fields(&project, &issue_type.id, start)
                    .await?;
                fields_from = page.next_start_at();
                required.extend(
                    page.fields
                        .into_iter()
                        .filter(|field| field.required == Some(true))
                        .filter_map(|field| field.name),
                );
            }
            println!("{:?} needs {required:?}", issue_type.name);
        }
    }

    // Jira Software: the active sprint of each Scrum board.
    let boards = BoardQuery::new()
        .with_project_key_or_id(&project)
        .with_board_type("scrum");
    for board in client.agile().list_boards(&boards).await?.values {
        let active = SprintQuery::new().with_state(["active"]);
        for sprint in client.agile().list_sprints(board.id, &active).await?.values {
            println!("{:?} runs {:?}", board.name, sprint.name);
        }
    }

    // Anything without a method.
    let request = ApiRequest::get(["rest", "api", "3", "configuration"]);
    let settings: serde_json::Value = client.request(&request).await?.json()?;
    println!("Voting enabled: {}", settings["votingEnabled"]);
    Ok(())
}
