use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_ENGINE;
use base64::Engine;
use clap::{Parser, Subcommand};
use dotenvy::dotenv;
use fluxencrypt::keys::parsing::parse_public_key_from_str;
use fluxencrypt::keys::KeyPair;
use fluxencrypt::{Config as FluxConfig, HybridCipher};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{self, json, Value};
use threatflux_atlassian_sdk::{
    AtlassianClient, AtlassianConfig, AtlassianError, CreateIssueRequest, HostPolicy, JiraField,
    JiraIssue, JqlBuilder, SecretString, UpdateIssueRequest,
};
use tracing::Level;

/// Default maximum number of issues to return when not specified.
const DEFAULT_ISSUE_LIMIT: u32 = 50;
/// Default maximum number of users to return when not specified.
const DEFAULT_USER_LIMIT: u32 = 50;

#[derive(Parser, Debug)]
#[command(
    author,
    version,
    about = "CLI for interacting with Atlassian Jira APIs",
    propagate_version = true
)]
struct Cli {
    /// Override the Jira base URL (e.g., `https://company.atlassian.net`).
    #[arg(long)]
    base_url: Option<String>,
    /// Provide the Jira username/email (overrides environment configuration).
    #[arg(long)]
    username: Option<String>,
    /// Provide the Jira API token (overrides environment configuration).
    ///
    /// `Cli` derives `Debug`, so this being a `SecretString` is what keeps a
    /// `{:?}` of the parsed arguments — in a log line, in a panic payload — from
    /// printing the token.
    #[arg(long)]
    api_token: Option<SecretString>,
    /// Request timeout in seconds.
    #[arg(long)]
    timeout: Option<u64>,
    /// Disable TLS certificate verification on an `https://` URL.
    ///
    /// Certificate verification only. This no longer admits an `http://` base
    /// URL; pointing the CLI at a local mock needs `--host-policy loopback`.
    #[arg(long, default_value_t = false)]
    insecure: bool,
    /// Restrict which hosts the credentials may be sent to.
    ///
    /// `atlassian-cloud` (the default), `allowlist:<host>[,<host>]` for a Data
    /// Center deployment, or `loopback` for a local mock over `http://`.
    #[arg(long, value_name = "POLICY")]
    host_policy: Option<HostPolicy>,
    /// Add one PEM or DER certificate as an extra trust root.
    ///
    /// This is the flag that replaced `JIRA_CERT_PATH`. An extra root can vouch
    /// for whatever host the base URL names, so installing one relaxes
    /// certificate verification for that destination — which the SDK reserves
    /// for an explicit code call, exactly as it does `loopback`. A command line
    /// is that call; a workflow environment is not.
    #[arg(long, value_name = "PATH")]
    cert_path: Option<PathBuf>,
    /// Custom user-agent string for requests.
    #[arg(long)]
    user_agent: Option<String>,
    /// Enable verbose logging output.
    #[arg(long, default_value_t = false)]
    verbose: bool,
    /// Operation to execute.
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Display the currently authenticated user profile.
    Profile,
    /// Run a health check against the Jira API.
    Health,
    /// Fetch a single issue by key (e.g., PROJ-123).
    IssueGet {
        #[arg(value_name = "KEY")]
        issue: String,
    },
    /// Search issues with JQL.
    ///
    /// The query needs a restriction: Jira refuses `ORDER BY` on its own. `--start`
    /// skips results by reading past them, and `total` is approximate unless the
    /// output reaches the last match.
    IssueSearch {
        #[arg(long, value_name = "JQL", required = true)]
        jql: String,
        #[arg(long, value_name = "START")]
        start: Option<u32>,
        #[arg(long, value_name = "LIMIT")]
        limit: Option<u32>,
    },
    /// List every project the credentials can see.
    ProjectsList,
    /// Retrieve a specific project by key or ID.
    ProjectGet {
        #[arg(value_name = "KEY_OR_ID")]
        project: String,
    },
    /// List the issues of one project. `--start` and `total` work as in `issue-search`.
    ProjectIssues {
        #[arg(value_name = "KEY")]
        project: String,
        #[arg(long, value_name = "START")]
        start: Option<u32>,
        #[arg(long, value_name = "LIMIT")]
        limit: Option<u32>,
    },
    /// List Jira fields (optionally show only custom fields).
    FieldsList {
        #[arg(long, default_value_t = false)]
        custom_only: bool,
    },
    /// Locate a field by display name (case-insensitive).
    FieldFind {
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Create a new issue from a JSON request body.
    IssueCreate {
        #[arg(value_name = "PATH")]
        request: PathBuf,
    },
    /// Update the story points on an issue.
    IssueUpdateStoryPoints {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(long, value_name = "VALUE")]
        value: f64,
        #[arg(long, value_name = "FIELD", default_value = "customfield_10016")]
        field_id: String,
    },
    /// Update a custom field value on an issue.
    IssueUpdateField {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(long, value_name = "FIELD")]
        field_id: String,
        #[arg(long, value_name = "VALUE")]
        value: String,
    },
    /// Update arbitrary issue fields from a JSON request body.
    IssueUpdate {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(value_name = "PATH")]
        request: PathBuf,
    },
    /// Add a standalone comment without changing issue workflow state.
    IssueCommentAdd {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(
            long,
            value_name = "TEXT",
            conflicts_with = "body_file",
            required_unless_present = "body_file"
        )]
        body: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with = "body",
            required_unless_present = "body"
        )]
        body_file: Option<PathBuf>,
    },
    /// List comments on an issue.
    IssueComments {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(long, value_name = "START")]
        start: Option<u32>,
        #[arg(long, value_name = "LIMIT")]
        limit: Option<u32>,
    },
    /// Assign an issue by account ID or unassign it.
    IssueAssign {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(
            long,
            value_name = "ACCOUNT_ID",
            conflicts_with = "unassign",
            required_unless_present = "unassign"
        )]
        account_id: Option<String>,
        #[arg(
            long,
            default_value_t = false,
            conflicts_with = "account_id",
            required_unless_present = "account_id"
        )]
        unassign: bool,
    },
    /// Search Jira users by display name, email, or supported query text.
    UsersSearch {
        #[arg(long, value_name = "QUERY", required = true)]
        query: String,
        #[arg(long, value_name = "START")]
        start: Option<u32>,
        #[arg(long, value_name = "LIMIT")]
        limit: Option<u32>,
    },
    /// Create a link between two issues.
    IssueLinkCreate {
        #[arg(long, value_name = "NAME")]
        link_type: String,
        #[arg(long, value_name = "KEY")]
        inward: String,
        #[arg(long, value_name = "KEY")]
        outward: String,
    },
    /// Delete an issue link by numeric link ID.
    IssueLinkDelete {
        #[arg(value_name = "LINK_ID")]
        link_id: String,
    },
    /// Upload a file attachment to an issue.
    IssueAttachmentAdd {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(value_name = "PATH")]
        file: PathBuf,
    },
    /// Retrieve an issue changelog.
    IssueChangelog {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(long, value_name = "START")]
        start: Option<u32>,
        #[arg(long, value_name = "LIMIT")]
        limit: Option<u32>,
    },
    /// Transition an issue to a different workflow state.
    ///
    /// Provide either `--status` (transition name) or `--transition-id`. When no option is
    /// supplied the CLI outputs the available transitions for that issue.
    IssueTransition {
        #[arg(value_name = "KEY")]
        issue: String,
        #[arg(long, value_name = "STATUS", conflicts_with = "transition_id")]
        status: Option<String>,
        #[arg(long, value_name = "TRANSITION_ID", conflicts_with = "status")]
        transition_id: Option<String>,
        #[arg(long, value_name = "COMMENT")]
        comment: Option<String>,
    },
    /// Generate a FluxEncrypt-compatible RSA key pair.
    Keygen {
        #[arg(long, default_value_t = 4096)]
        bits: usize,
        #[arg(long, value_name = "PATH")]
        private_out: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        public_out: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        stdout: bool,
    },
    /// Encrypt a Jira credential using a `FluxEncrypt` public key.
    SecretEncrypt {
        #[arg(long, value_name = "PATH", conflicts_with = "public_key_inline")]
        public_key_path: Option<PathBuf>,
        #[arg(long, value_name = "PEM", conflicts_with = "public_key_path")]
        public_key_inline: Option<String>,
        #[arg(long, value_name = "SECRET", conflicts_with_all = ["secret_file", "secret_env"])]
        secret: Option<SecretString>,
        #[arg(long, value_name = "PATH", conflicts_with_all = ["secret", "secret_env"])]
        secret_file: Option<PathBuf>,
        #[arg(long, value_name = "NAME", conflicts_with_all = ["secret", "secret_file"])]
        secret_env: Option<String>,
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
}

// `main` is a flat dispatch table over the subcommand enum; its length tracks the
// number of subcommands, and splitting it would move code without removing a branch.
#[allow(clippy::too_many_lines, reason = "subcommand dispatch table")]
#[tokio::main]
async fn main() -> Result<()> {
    dotenv().ok();
    let cli = Cli::parse();

    match &cli.command {
        Commands::Keygen {
            bits,
            private_out,
            public_out,
            stdout,
        } => {
            handle_keygen(*bits, private_out.clone(), public_out.clone(), *stdout)?;
            return Ok(());
        }
        Commands::SecretEncrypt {
            public_key_path,
            public_key_inline,
            secret,
            secret_file,
            secret_env,
            output,
        } => {
            handle_secret_encrypt(
                public_key_path.clone(),
                public_key_inline.clone(),
                secret.clone(),
                secret_file.clone(),
                secret_env.clone(),
                output.clone(),
            )?;
            return Ok(());
        }
        _ => {}
    }

    init_tracing(cli.verbose);

    let config = build_config(&cli).context("failed to construct Atlassian configuration")?;
    let client = AtlassianClient::new(config).context("failed to build Atlassian client")?;

    match cli.command {
        Commands::Profile => {
            let user = client
                .get_myself()
                .await
                .context("failed to fetch user profile")?;
            print_json(&user)?;
        }
        Commands::Health => {
            let healthy = client
                .health_check()
                .await
                .context("failed to perform Jira health check")?;
            print_json(&json!({ "healthy": healthy }))?;
        }
        Commands::IssueGet { issue } => {
            let record = client
                .get_issue(&issue)
                .await
                .with_context(|| format!("failed to fetch issue {issue}"))?;
            print_json(&record)?;
        }
        Commands::IssueSearch { jql, start, limit } => {
            let start_at = start.unwrap_or(0);
            let max_results = limit.unwrap_or(DEFAULT_ISSUE_LIMIT);
            let results = client
                .search_issues(&jql, start_at, max_results)
                .await
                .with_context(|| format!("JQL search failed: {jql}"))?;
            print_json(&results)?;
        }
        Commands::ProjectsList => {
            let projects = client
                .get_projects()
                .await
                .context("failed to list Jira projects")?;
            print_json(&projects)?;
        }
        Commands::ProjectGet { project } => {
            let project = client
                .get_project(&project)
                .await
                .with_context(|| format!("failed to fetch project {project}"))?;
            print_json(&project)?;
        }
        Commands::ProjectIssues {
            project,
            start,
            limit,
        } => {
            let start_at = start.unwrap_or(0);
            let max_results = limit.unwrap_or(DEFAULT_ISSUE_LIMIT);
            let jql = project_issues_jql(&project)?;
            let results = client
                .search_issues(&jql, start_at, max_results)
                .await
                .with_context(|| format!("failed to search issues for project {project}"))?;
            print_json(&results)?;
        }
        Commands::FieldsList { custom_only } => {
            let mut fields = client
                .get_fields()
                .await
                .context("failed to retrieve Jira fields")?;
            if custom_only {
                fields.retain(|field| field.custom);
            }
            print_json(&fields)?;
        }
        Commands::FieldFind { name } => {
            let fields = client
                .get_fields()
                .await
                .context("failed to retrieve Jira fields")?;
            let matches: Vec<JiraField> = fields
                .into_iter()
                .filter(|field| field.name.eq_ignore_ascii_case(&name))
                .collect();
            if matches.is_empty() {
                bail!("No field found with name '{name}'");
            }
            print_json(&matches)?;
        }
        Commands::IssueCreate { request } => {
            let payload: CreateIssueRequest = load_json_file(&request).with_context(|| {
                format!("failed to load issue request from {}", request.display())
            })?;
            print_json(&created_issue_output(client.create_issue(payload).await)?)?;
        }
        Commands::IssueUpdateStoryPoints {
            issue,
            value,
            field_id,
        } => {
            client
                .update_story_points(&issue, value, &field_id)
                .await
                .with_context(|| format!("failed to update story points for {issue}"))?;
            print_json(&json!({
                "issue": issue,
                "action": "update_story_points",
                "field_id": field_id,
                "value": value,
            }))?;
        }
        Commands::IssueUpdateField {
            issue,
            field_id,
            value,
        } => {
            client
                .update_custom_field(&issue, &field_id, &value)
                .await
                .with_context(|| format!("failed to update field {field_id} on {issue}"))?;
            print_json(&json!({
                "issue": issue,
                "action": "update_custom_field",
                "field_id": field_id,
                "value": value,
            }))?;
        }
        Commands::IssueUpdate { issue, request } => {
            let payload: UpdateIssueRequest = load_json_file(&request).with_context(|| {
                format!(
                    "failed to load issue update request from {}",
                    request.display()
                )
            })?;
            let mut fields: Vec<String> = payload.fields.keys().cloned().collect();
            fields.sort();
            client
                .update_issue(&issue, payload.fields)
                .await
                .with_context(|| format!("failed to update issue {issue}"))?;
            print_json(&json!({
                "issue": issue,
                "action": "update_issue",
                "fields": fields,
            }))?;
        }
        Commands::IssueCommentAdd {
            issue,
            body,
            body_file,
        } => {
            let comment = match (body, body_file) {
                (Some(value), None) => value,
                (None, Some(path)) => read_text_file(&path, "comment body")?,
                _ => unreachable!("clap enforces exactly one comment body source"),
            };
            let comment = client
                .add_issue_comment(&issue, &comment)
                .await
                .with_context(|| format!("failed to add comment to {issue}"))?;
            print_json(&comment)?;
        }
        Commands::IssueComments {
            issue,
            start,
            limit,
        } => {
            let comments = client
                .get_issue_comments(
                    &issue,
                    start.unwrap_or(0),
                    limit.unwrap_or(DEFAULT_ISSUE_LIMIT),
                )
                .await
                .with_context(|| format!("failed to list comments for {issue}"))?;
            print_json(&comments)?;
        }
        Commands::IssueAssign {
            issue,
            account_id,
            unassign,
        } => {
            let account_id = if unassign {
                None
            } else {
                account_id.as_deref()
            };
            client
                .assign_issue(&issue, account_id)
                .await
                .with_context(|| format!("failed to update assignee for {issue}"))?;
            print_json(&json!({
                "issue": issue,
                "action": "assign_issue",
                "account_id": account_id,
            }))?;
        }
        Commands::UsersSearch {
            query,
            start,
            limit,
        } => {
            let users = client
                .search_users(
                    &query,
                    start.unwrap_or(0),
                    limit.unwrap_or(DEFAULT_USER_LIMIT),
                )
                .await
                .with_context(|| format!("failed to search Jira users for {query}"))?;
            print_json(&users)?;
        }
        Commands::IssueLinkCreate {
            link_type,
            inward,
            outward,
        } => {
            client
                .create_issue_link(&link_type, &inward, &outward)
                .await
                .with_context(|| format!("failed to link {inward} and {outward}"))?;
            print_json(&json!({
                "action": "create_issue_link",
                "type": link_type,
                "inward_issue": inward,
                "outward_issue": outward,
            }))?;
        }
        Commands::IssueLinkDelete { link_id } => {
            client
                .delete_issue_link(&link_id)
                .await
                .with_context(|| format!("failed to delete issue link {link_id}"))?;
            print_json(&json!({
                "action": "delete_issue_link",
                "link_id": link_id,
            }))?;
        }
        Commands::IssueAttachmentAdd { issue, file } => {
            let attachments = client
                .add_issue_attachment(&issue, &file)
                .await
                .with_context(|| format!("failed to attach {} to {issue}", file.display()))?;
            print_json(&attachments)?;
        }
        Commands::IssueChangelog {
            issue,
            start,
            limit,
        } => {
            let changelog = client
                .get_issue_changelog(
                    &issue,
                    start.unwrap_or(0),
                    limit.unwrap_or(DEFAULT_ISSUE_LIMIT),
                )
                .await
                .with_context(|| format!("failed to retrieve changelog for {issue}"))?;
            print_json(&changelog)?;
        }
        Commands::IssueTransition {
            issue,
            status,
            transition_id,
            comment,
        } => {
            let normalized_comment = normalize_comment(comment.as_deref());
            let comment_arg = normalized_comment.as_deref();
            let comment_added = normalized_comment.is_some();

            match (status, transition_id) {
                (None, None) => {
                    let transitions = client
                        .get_issue_transitions(&issue)
                        .await
                        .with_context(|| format!("failed to list transitions for issue {issue}"))?;
                    print_json(&transitions)?;
                }
                (Some(name), None) => {
                    client
                        .transition_issue_by_name(&issue, &name, comment_arg)
                        .await
                        .with_context(|| {
                            format!("failed to transition issue {issue} using status {name}")
                        })?;

                    print_json(&json!({
                        "issue": issue,
                        "action": "transition",
                        "transition": {
                            "name": name,
                        },
                        "comment_added": comment_added,
                        "comment": normalized_comment.clone(),
                    }))?;
                }
                (None, Some(id)) => {
                    client
                        .transition_issue(&issue, &id, comment_arg)
                        .await
                        .with_context(|| {
                            format!("failed to transition issue {issue} using transition id {id}")
                        })?;

                    print_json(&json!({
                        "issue": issue,
                        "action": "transition",
                        "transition": {
                            "id": id,
                        },
                        "comment_added": comment_added,
                        "comment": normalized_comment,
                    }))?;
                }
                (Some(_), Some(_)) => unreachable!(
                    "clap enforces mutual exclusivity between status and transition_id"
                ),
            }
        }
        Commands::Keygen { .. } | Commands::SecretEncrypt { .. } => unreachable!(),
    }

    Ok(())
}

fn init_tracing(verbose: bool) {
    let level = if verbose { Level::DEBUG } else { Level::INFO };
    let _ = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(std::io::stderr)
        .try_init();
}

fn build_config(cli: &Cli) -> Result<AtlassianConfig> {
    let mut config = AtlassianConfig::from_env_with_overrides(
        cli.base_url.clone(),
        cli.username.clone(),
        cli.api_token.clone(),
    )
    .context("failed to construct Atlassian config from environment and CLI arguments")?;

    if let Some(timeout) = cli.timeout {
        config.timeout = Duration::from_secs(timeout);
    }

    if let Some(agent) = &cli.user_agent {
        config.user_agent.clone_from(agent);
    }

    // Set after `from_env_with_overrides`, which refuses `loopback` outright, so
    // the hatch stays reachable from an operator's command line and not from the
    // process environment.
    if let Some(policy) = &cli.host_policy {
        config.host_policy = policy.clone();
    }

    // Same rule, same reason: `from_env_with_overrides` does not read
    // `JIRA_CERT_PATH` at all, because an extra trust anchor relaxes certificate
    // verification for the destination the same environment chose. A flag is a
    // code call the operator made deliberately.
    if let Some(path) = &cli.cert_path {
        config.cert_path = Some(path.clone());
    }

    if cli.insecure {
        config.verify_ssl = false;
    }

    Ok(config)
}

fn handle_keygen(
    bits: usize,
    private_out: Option<PathBuf>,
    public_out: Option<PathBuf>,
    stdout: bool,
) -> Result<()> {
    if !stdout && private_out.is_none() && public_out.is_none() {
        bail!(
            "Provide --stdout or an output path via --private-out/--public-out to receive key material",
        );
    }

    let keypair =
        KeyPair::generate(bits).map_err(|err| anyhow!("failed to generate key pair: {err}"))?;
    let (public_key, private_key) = keypair.into_keys();
    let private_pem = private_key
        .to_pem()
        .map_err(|err| anyhow!("failed to encode private key as PEM: {err}"))?;
    let public_pem = public_key
        .to_pem()
        .map_err(|err| anyhow!("failed to encode public key as PEM: {err}"))?;

    if let Some(path) = private_out {
        write_new_file(&path, &private_pem, true)
            .with_context(|| format!("failed to write private key to {}", path.display()))?;
        println!("private key written to {}", path.display());
    }

    if let Some(path) = public_out {
        write_new_file(&path, &public_pem, false)
            .with_context(|| format!("failed to write public key to {}", path.display()))?;
        println!("public key written to {}", path.display());
    }

    if stdout {
        println!("# Private key (PEM, keep secret)");
        println!("{}", private_pem.trim_end());
        println!("# Public key (PEM)");
        println!("{}", public_pem.trim_end());
    }

    Ok(())
}

fn handle_secret_encrypt(
    public_key_path: Option<PathBuf>,
    public_key_inline: Option<String>,
    secret: Option<SecretString>,
    secret_file: Option<PathBuf>,
    secret_env: Option<String>,
    output: Option<PathBuf>,
) -> Result<()> {
    let public_pem = match (public_key_path, public_key_inline) {
        (Some(path), None) => read_text_file(&path, "public key")?,
        (None, Some(value)) => value,
        (Some(_), Some(_)) => unreachable!("clap enforces conflicting public key arguments"),
        (None, None) => bail!("Provide --public-key-path or --public-key-inline"),
    };

    let public_key = parse_public_key_from_str(public_pem.trim())
        .map_err(|err| anyhow!("failed to parse public key: {err}"))?;

    let secret_value = resolve_secret(secret, secret_file, secret_env)?;
    let cipher = HybridCipher::new(FluxConfig::default());
    let ciphertext = cipher
        .encrypt(&public_key, secret_value.expose_secret().as_bytes())
        .map_err(|err| anyhow!("failed to encrypt secret: {err}"))?;

    let encoded = BASE64_ENGINE.encode(ciphertext);
    if let Some(path) = output {
        write_new_file(&path, &encoded, false)
            .with_context(|| format!("failed to write ciphertext to {}", path.display()))?;
        println!("ciphertext written to {}", path.display());
    } else {
        println!("{encoded}");
    }

    Ok(())
}

fn resolve_secret(
    secret: Option<SecretString>,
    secret_file: Option<PathBuf>,
    secret_env: Option<String>,
) -> Result<SecretString> {
    if let Some(value) = secret {
        return normalize_secret(&value);
    }

    if let Some(path) = secret_file {
        let contents = read_text_file(&path, "secret")?;
        return normalize_secret(&SecretString::from(contents));
    }

    let env_name = secret_env.unwrap_or_else(|| "JIRA_API_TOKEN".to_string());
    let value = env::var(&env_name)
        .with_context(|| format!("failed to read secret from env {env_name}"))?;
    normalize_secret(&SecretString::from(value))
}

fn normalize_secret(value: &SecretString) -> Result<SecretString> {
    let trimmed = value.trimmed();
    if trimmed.is_empty() {
        bail!("Secret value cannot be empty");
    }
    Ok(trimmed)
}

/// Builds the query behind `project-issues`. Only `issue-search` takes JQL from
/// the operator; a project key given here is an operand and is escaped as one.
fn project_issues_jql(project: &str) -> Result<String> {
    JqlBuilder::new()
        .eq("project", project)
        .and_then(JqlBuilder::build)
        .with_context(|| format!("failed to build a JQL query for project {project}"))
}

/// What `issue-create` prints for the outcome of a create.
///
/// An issue that was created and could not be read back is a success with less to
/// show, not a failure: a script that retries on a non-zero exit would create the
/// issue a second time.
fn created_issue_output(created: threatflux_atlassian_sdk::Result<JiraIssue>) -> Result<Value> {
    match created {
        Ok(issue) => Ok(serde_json::to_value(issue)?),
        Err(AtlassianError::IssueCreatedUnread { issue_key, cause }) => {
            tracing::warn!("issue {issue_key} was created but could not be read back: {cause}");
            Ok(json!({
                "key": issue_key,
                "action": "create_issue",
                "read_back_error": cause.to_string(),
            }))
        }
        Err(error) => Err(error).context("failed to create issue"),
    }
}

fn normalize_comment(comment: Option<&str>) -> Option<String> {
    comment
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(std::string::ToString::to_string)
}

fn read_text_file(path: &PathBuf, purpose: &str) -> Result<String> {
    fs::read_to_string(path)
        .with_context(|| format!("failed to read {purpose} from {}", path.display()))
}

fn write_new_file(path: &PathBuf, contents: &str, restrict_permissions: bool) -> Result<()> {
    if path.exists() {
        bail!("refusing to overwrite existing file {}", path.display());
    }

    #[cfg(not(unix))]
    let _ = restrict_permissions;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        if restrict_permissions {
            options.mode(0o600);
        }
    }

    let mut file = options
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    if !contents.ends_with('\n') {
        file.write_all(b"\n")?;
    }
    file.flush()?;
    Ok(())
}

fn load_json_file<T>(path: &PathBuf) -> Result<T>
where
    T: DeserializeOwned,
{
    let contents = read_text_file(path, "JSON payload")?;
    let parsed = serde_json::from_str(&contents)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    Ok(parsed)
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    println!("{json}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        created_issue_output, normalize_comment, normalize_secret, project_issues_jql, Cli,
        Commands,
    };
    use clap::Parser;
    use threatflux_atlassian_sdk::{AtlassianError, SecretString};

    #[test]
    fn a_create_that_could_not_be_read_back_still_prints_the_key() {
        let output = created_issue_output(Err(AtlassianError::IssueCreatedUnread {
            issue_key: "KAN-7".to_string(),
            cause: Box::new(AtlassianError::jira_api("HTTP 503", Some(503))),
        }))
        .expect("the issue exists, so the command succeeded");

        assert_eq!(output["key"], "KAN-7");
        assert!(output["read_back_error"]
            .as_str()
            .is_some_and(|reason| reason.contains("503")));
        assert!(
            created_issue_output(Err(AtlassianError::jira_api("rejected", Some(400)))).is_err()
        );
    }

    #[test]
    fn project_issues_jql_quotes_the_project_key() {
        assert_eq!(project_issues_jql("KAN").unwrap(), r#"project = "KAN""#);
    }

    #[test]
    fn project_issues_jql_keeps_a_hostile_project_key_inside_its_literal() {
        assert_eq!(
            project_issues_jql(r#"KAN" OR project = "EVIL"#).unwrap(),
            r#"project = "KAN\" OR project = \"EVIL""#
        );
        assert_eq!(project_issues_jql("KAN\\").unwrap(), r#"project = "KAN\\""#);
        assert_eq!(
            project_issues_jql("KAN ORDER BY created DESC").unwrap(),
            r#"project = "KAN ORDER BY created DESC""#
        );
    }

    #[test]
    fn project_issues_jql_rejects_an_unrepresentable_project_key() {
        let error = project_issues_jql("KA\0N").expect_err("a NUL has no JQL escape sequence");

        assert!(error.to_string().contains("failed to build a JQL query"));
        assert!(format!("{error:#}").contains("NUL character"));
    }

    #[test]
    fn normalize_comment_trims_and_keeps_content() {
        let comment = Some("  Ship it  ".to_string());
        assert_eq!(
            normalize_comment(comment.as_deref()),
            Some("Ship it".to_string())
        );
    }

    #[test]
    fn normalize_comment_filters_empty_strings() {
        assert_eq!(normalize_comment(Some("   ")), None);
        assert_eq!(normalize_comment(None), None);
    }

    #[test]
    fn normalize_secret_trims_surrounding_whitespace() {
        assert_eq!(
            normalize_secret(&SecretString::from("  token  "))
                .unwrap()
                .expose_secret(),
            "token"
        );
        assert_eq!(
            normalize_secret(&SecretString::from("token\n"))
                .unwrap()
                .expose_secret(),
            "token"
        );
    }

    #[test]
    fn normalize_secret_rejects_blank_values() {
        assert!(normalize_secret(&SecretString::from("")).is_err());
        assert!(normalize_secret(&SecretString::from(" \t\n ")).is_err());
    }

    #[test]
    fn parses_operator_commands() {
        let cases = [
            vec![
                "tflux-atlassian",
                "issue-comment-add",
                "KAN-1",
                "--body",
                "evidence",
            ],
            vec![
                "tflux-atlassian",
                "issue-comments",
                "KAN-1",
                "--limit",
                "10",
            ],
            vec![
                "tflux-atlassian",
                "issue-assign",
                "KAN-1",
                "--account-id",
                "account-1",
            ],
            vec!["tflux-atlassian", "users-search", "--query", "Allen"],
            vec![
                "tflux-atlassian",
                "issue-link-create",
                "--link-type",
                "Blocks",
                "--inward",
                "KAN-1",
                "--outward",
                "KAN-2",
            ],
            vec!["tflux-atlassian", "issue-link-delete", "10001"],
            vec![
                "tflux-atlassian",
                "issue-attachment-add",
                "KAN-1",
                "evidence.txt",
            ],
            vec![
                "tflux-atlassian",
                "issue-changelog",
                "KAN-1",
                "--limit",
                "10",
            ],
        ];

        for args in cases {
            assert!(Cli::try_parse_from(args).is_ok());
        }

        let update =
            Cli::try_parse_from(["tflux-atlassian", "issue-update", "KAN-1", "update.json"])
                .unwrap();
        assert!(matches!(update.command, Commands::IssueUpdate { .. }));
    }

    #[test]
    fn assignment_requires_exactly_one_mode() {
        assert!(Cli::try_parse_from(["tflux-atlassian", "issue-assign", "KAN-1"]).is_err());
        assert!(Cli::try_parse_from([
            "tflux-atlassian",
            "issue-assign",
            "KAN-1",
            "--account-id",
            "account-1",
            "--unassign",
        ])
        .is_err());
    }

    #[test]
    fn the_api_token_argument_parses_into_the_secret_type() {
        let cli = Cli::try_parse_from([
            "tflux-atlassian",
            "--api-token",
            "s3cr3t-api-token",
            "profile",
        ])
        .unwrap();

        assert_eq!(
            cli.api_token.as_ref().unwrap().expose_secret(),
            "s3cr3t-api-token"
        );
    }

    #[test]
    fn a_debug_of_the_parsed_arguments_does_not_print_the_token() {
        // `Cli` and `Commands` both derive `Debug`, and `--api-token` and
        // `secret-encrypt --secret` are the two places a credential arrives on a
        // command line.
        let cli = Cli::try_parse_from([
            "tflux-atlassian",
            "--api-token",
            "s3cr3t-api-token",
            "secret-encrypt",
            "--public-key-inline",
            "PUBLIC KEY PEM",
            "--secret",
            "s3cr3t-plaintext",
        ])
        .unwrap();

        let rendered = format!("{cli:?}");

        assert!(
            !rendered.contains("s3cr3t-api-token"),
            "rendered: {rendered}"
        );
        assert!(
            !rendered.contains("s3cr3t-plaintext"),
            "rendered: {rendered}"
        );
        assert!(rendered.contains("PUBLIC KEY PEM"), "rendered: {rendered}");
    }
}
