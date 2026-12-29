//! Sign a user in with OAuth 2.0 (3LO) and read one issue as them.
//!
//! Register an app in the Atlassian developer console, then set
//! `ATLASSIAN_CLIENT_ID`, `ATLASSIAN_CLIENT_SECRET` and `ATLASSIAN_REDIRECT_URI`.
//! The redirect URI has to match the one registered; the page it opens may fail to
//! load, since only its address is needed here.

use std::io::{stdin, stdout, Write};

use threatflux_atlassian_sdk::{
    AtlassianClient, AtlassianConfig, AuthManager, AuthorizationResponse, OAuthConfig,
};
use url::Url;

fn ask(question: &str) -> std::io::Result<String> {
    print!("{question}: ");
    stdout().flush()?;
    let mut answer = String::new();
    stdin().read_line(&mut answer)?;
    Ok(answer.trim().to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = OAuthConfig::new(
        std::env::var("ATLASSIAN_CLIENT_ID")?,
        std::env::var("ATLASSIAN_CLIENT_SECRET")?,
        &std::env::var("ATLASSIAN_REDIRECT_URI")?,
        ["read:jira-work"],
    )?;
    let mut auth = AuthManager::new(config);

    println!("Open this address and grant access:");
    println!("{}", auth.generate_authorization_url()?);
    let callback = Url::parse(&ask("Address the browser was sent to")?)?;
    let parameter = |name: &str| {
        callback
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };

    let token = auth
        .exchange_code_for_token(AuthorizationResponse {
            code: parameter("code").ok_or("that address has no code")?.into(),
            state: parameter("state"),
        })
        .await?;

    let sites = auth.accessible_resources().await?;
    let site = sites.first().ok_or("the grant reaches no site")?;
    println!("Reading from {}", site.name);

    let client = AtlassianClient::new(AtlassianConfig::bearer(
        AtlassianConfig::gateway_url(&site.id)?,
        token.access_token,
    )?)?;
    let issue = client.get_issue(&ask("Issue key")?).await?;
    println!("{}: {}", issue.key, issue.fields.summary);
    Ok(())
}
