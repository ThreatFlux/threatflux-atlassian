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
    for issue_type in client
        .v3()
        .list_create_issue_types(&project, 0)
        .await?
        .issue_types
    {
        let fields = client
            .v3()
            .list_create_fields(&project, &issue_type.id, 0)
            .await?;
        let required: Vec<_> = fields
            .fields
            .iter()
            .filter(|field| field.required == Some(true))
            .filter_map(|field| field.name.as_deref())
            .collect();
        println!("{:?} needs {required:?}", issue_type.name);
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
