//! OAuth 2.0 (3LO) for the Atlassian REST APIs.
//!
//! [`AuthManager`] runs the authorization-code flow Atlassian documents for apps
//! that act on a user's behalf: it builds the consent URL, exchanges the code,
//! refreshes the token, and lists the sites the token reaches. The access token
//! then goes to an [`AtlassianClient`](crate::AtlassianClient) as a bearer token.
//!
//! ```rust,no_run
//! use threatflux_atlassian_sdk::{
//!     AtlassianClient, AtlassianConfig, AuthManager, AuthorizationResponse, OAuthConfig,
//! };
//!
//! # async fn example(code: String, state: String) -> threatflux_atlassian_sdk::Result<()> {
//! let config = OAuthConfig::new(
//!     "client-id",
//!     "client-secret",
//!     "https://app.example.com/callback",
//!     ["read:jira-work", "write:jira-work"],
//! )?
//! .with_offline_access();
//! let mut auth = AuthManager::new(config);
//!
//! // Send the user here. Atlassian calls the redirect URI with a code and the state.
//! let consent_url = auth.generate_authorization_url()?;
//!
//! let token = auth
//!     .exchange_code_for_token(AuthorizationResponse {
//!         code: code.into(),
//!         state: Some(state),
//!     })
//!     .await?;
//! let sites = auth.accessible_resources().await?;
//! let Some(site) = sites.first() else {
//!     return Ok(()); // The grant reaches no site.
//! };
//! let client = AtlassianClient::new(AtlassianConfig::bearer(
//!     AtlassianConfig::gateway_url(&site.id)?,
//!     token.access_token,
//! )?)?;
//! # Ok(())
//! # }
//! ```
//!
//! # What stays with the caller
//!
//! This crate starts no callback server and stores nothing. Atlassian rotates
//! refresh tokens: every refresh returns a new one and retires the old, so a
//! caller that persists tokens saves the result of each
//! [`refresh_token`](AuthManager::refresh_token) and restores it with
//! [`with_token`](AuthManager::with_token).

use crate::error::{
    map_error_response, AtlassianError, DiagnosticsPolicy, FailureContext, FailureShape, Result,
};
pub use crate::oauth_timestamp::{OAuthTimestamp, ParseOAuthTimestampError};
use crate::secret::SecretString;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, info, warn};
use url::Url;

/// Where Atlassian lists the sites an access token reaches.
const ACCESSIBLE_RESOURCES_URL: &str = "https://api.atlassian.com/oauth/token/accessible-resources";

/// The scope that makes Atlassian issue a refresh token.
const OFFLINE_ACCESS: &str = "offline_access";

/// OAuth 2.0 (3LO) application settings.
///
/// Not `Serialize`: `client_secret` and `code_verifier`, the PKCE secret that
/// binds an authorization code to this client, are credentials, so a serialized
/// configuration is a serialized credential. `Deserialize` is kept, and a deserialized
/// configuration simply carries no verifier until one is generated.
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthConfig {
    /// Client ID for OAuth application
    pub client_id: String,
    /// Client secret for OAuth application
    ///
    /// Atlassian's token endpoint requires it.
    #[serde(default)]
    pub client_secret: Option<SecretString>,
    /// Authorization endpoint URL
    pub authorization_endpoint: Url,
    /// Token endpoint URL
    pub token_endpoint: Url,
    /// Redirect URI for OAuth callback
    pub redirect_uri: Url,
    /// OAuth scopes requested
    pub scopes: Vec<String>,
    /// PKCE code verifier for enhanced security
    ///
    /// Set together with [`state`](Self::state), it lets a new [`AuthManager`] finish a
    /// sign-in that another one started.
    pub code_verifier: Option<SecretString>,
    /// State parameter for CSRF protection
    pub state: Option<String>,
}

impl OAuthConfig {
    /// Settings for an app registered in the Atlassian developer console.
    ///
    /// `scopes` are the ones the app was granted there, such as `read:jira-work`.
    /// Add [`with_offline_access`](Self::with_offline_access) to receive a refresh
    /// token.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Configuration`] if `redirect_uri` is not a URL.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<SecretString>,
        redirect_uri: &str,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self> {
        Ok(Self {
            client_id: client_id.into(),
            client_secret: Some(client_secret.into()),
            authorization_endpoint: Url::parse("https://auth.atlassian.com/authorize")?,
            token_endpoint: Url::parse("https://auth.atlassian.com/oauth/token")?,
            redirect_uri: Url::parse(redirect_uri)?,
            scopes: scopes.into_iter().map(Into::into).collect(),
            code_verifier: None,
            state: None,
        })
    }

    /// Ask for a refresh token as well, through the `offline_access` scope.
    #[must_use]
    pub fn with_offline_access(mut self) -> Self {
        if !self.scopes.iter().any(|scope| scope == OFFLINE_ACCESS) {
            self.scopes.push(OFFLINE_ACCESS.to_string());
        }
        self
    }
}

/// A site an access token reaches, from Atlassian's accessible-resources list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct AccessibleResource {
    /// The site's cloud id, which [`AtlassianConfig::gateway_url`] takes.
    ///
    /// [`AtlassianConfig::gateway_url`]: crate::AtlassianConfig::gateway_url
    pub id: String,
    /// The site's name.
    #[serde(default)]
    pub name: String,
    /// The site's own URL.
    #[serde(default)]
    pub url: String,
    /// The scopes granted on the site.
    ///
    /// A site appears once per product, so two entries can share an
    /// [`id`](Self::id) and differ here.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The site's avatar.
    #[serde(default, rename = "avatarUrl")]
    pub avatar_url: Option<String>,
}

/// The body of a token request, in either of its two forms.
#[derive(Serialize)]
struct TokenRequest<'a> {
    grant_type: &'static str,
    client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_uri: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_verifier: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
}

/// OAuth access token information
///
/// Not `Serialize`: the access and refresh tokens are bearer credentials, and a
/// token that can be written to a cache file or a log line is a token that will
/// be. `Deserialize` is kept because a stored token has to be readable.
#[derive(Debug, Clone, Deserialize)]
pub struct AccessToken {
    /// The access token string
    pub access_token: SecretString,
    /// Token type (usually "Bearer")
    #[serde(default = "bearer")]
    pub token_type: String,
    /// UTC token expiration timestamp, deserialized from an RFC 3339 string.
    ///
    /// Since SDK 0.6.0, use `OAuthTimestamp::from_unix_parts` to convert a
    /// previous Chrono value's Unix seconds and fractional nanoseconds.
    pub expires_at: Option<OAuthTimestamp>,
    /// Refresh token for renewals
    pub refresh_token: Option<SecretString>,
    /// Granted scopes
    pub scope: Option<String>,
}

/// Authorization server response
#[derive(Debug, Deserialize)]
pub struct AuthorizationResponse {
    /// Authorization code from OAuth flow
    pub code: SecretString,
    /// State parameter for validation
    pub state: Option<String>,
}

/// Token endpoint response
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    /// Access token
    pub access_token: SecretString,
    /// Token type
    ///
    /// `Bearer` when the reply does not say. Atlassian's documented one does not.
    #[serde(default = "bearer")]
    pub token_type: String,
    /// Expires in seconds
    pub expires_in: Option<u64>,
    /// Refresh token
    pub refresh_token: Option<SecretString>,
    /// Granted scope
    pub scope: Option<String>,
}

/// The type of a token whose reply names none.
fn bearer() -> String {
    "Bearer".to_string()
}

impl TokenResponse {
    fn into_access_token(
        self,
        now: OAuthTimestamp,
        previous_refresh_token: Option<SecretString>,
    ) -> Result<AccessToken> {
        let expires_at = self
            .expires_in
            .map(|seconds| {
                let invalid_lifetime =
                    || AtlassianError::auth("OAuth token lifetime is out of range");
                let seconds = i64::try_from(seconds).map_err(|_| invalid_lifetime())?;
                now.checked_add_seconds(seconds)
                    .ok_or_else(invalid_lifetime)
            })
            .transpose()?;

        Ok(AccessToken {
            access_token: self.access_token,
            token_type: self.token_type,
            expires_at,
            refresh_token: self.refresh_token.or(previous_refresh_token),
            scope: self.scope,
        })
    }
}

impl AccessToken {
    /// Whether both were issued by the same exchange.
    fn is_same_as(&self, other: &Self) -> bool {
        fn secrets(token: &AccessToken) -> (&str, Option<&str>) {
            let refresh_token = token.refresh_token.as_ref();
            (
                token.access_token.expose_secret(),
                refresh_token.map(SecretString::expose_secret),
            )
        }
        secrets(self) == secrets(other)
    }
}

/// A sign-in whose callback has not arrived.
#[derive(Debug, Clone)]
struct PendingSignIn {
    /// The state its URL carries, which the callback has to bring back.
    state: String,
    /// The PKCE secret its URL carries the challenge of.
    code_verifier: SecretString,
}

/// What one sign-in obtained, and which sign-in it was.
#[derive(Debug, Clone, Default)]
struct Session {
    /// Goes up with every sign-in and sign-out, and stays through a renewal.
    number: u64,
    /// The token, or none before a sign-in and after a sign-out.
    token: Option<AccessToken>,
    /// The sign-in that would replace this session. It ends with the session, so a
    /// callback that arrives after a sign-out finds nothing to complete.
    pending: Option<PendingSignIn>,
}

impl Session {
    /// This session, if it is still the one that `number` names.
    ///
    /// A token exchange takes a while. A sign-out or another sign-in that happens
    /// meanwhile stands, and what the exchange obtained must not outlive it.
    fn in_force(&mut self, number: u64) -> Result<&mut Self> {
        if self.number == number {
            Ok(self)
        } else {
            Err(AtlassianError::auth(
                "The session was superseded by a sign-out or another sign-in, so the token obtained for it was discarded",
            ))
        }
    }

    /// Takes the sign-in that `callback` completes, and returns its PKCE secret.
    ///
    /// The code in the callback works once, so one caller gets it. A callback that does
    /// not match leaves the sign-in waiting for the one that does.
    fn claim(&mut self, callback: &AuthorizationResponse) -> Result<SecretString> {
        let pending = self.pending.take().ok_or_else(|| {
            AtlassianError::auth(
                "No state to check the callback against: no sign-in is waiting for one",
            )
        })?;
        if callback.state.as_ref() == Some(&pending.state) {
            Ok(pending.code_verifier)
        } else {
            self.pending = Some(pending);
            Err(AtlassianError::auth(
                "Invalid state parameter - possible CSRF attack",
            ))
        }
    }

    /// Ends this session, with any sign-in begun in it, and starts the next one with
    /// `token`.
    fn replace(&mut self, token: Option<AccessToken>) {
        *self = Self {
            number: self.number + 1,
            token,
            pending: None,
        };
    }
}

/// Runs the OAuth 2.0 authorization-code flow and holds the resulting token.
#[derive(Debug)]
pub struct AuthManager {
    /// OAuth configuration
    config: OAuthConfig,
    /// HTTP client for token requests
    client: reqwest::Client,
    /// The sign-in in force
    session: RwLock<Session>,
    /// Held from reading a refresh token until its successor is stored
    renewal: Mutex<()>,
    /// How much of a failing token-endpoint response may reach an error
    diagnostics: DiagnosticsPolicy,
    /// How long one request may take
    timeout: Duration,
}

impl AuthManager {
    /// Create new authorization manager
    pub fn new(mut config: OAuthConfig) -> Self {
        // A token request carries the client secret in its body, so it goes to the
        // configured endpoint and nowhere a redirect points.
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|err| {
                warn!(
                    ?err,
                    "failed to build HTTP client without system proxy discovery; falling back"
                );
                reqwest::Client::new()
            });
        let pending = config.state.take().zip(config.code_verifier.take());
        let session = RwLock::new(Session {
            pending: pending.map(|(state, code_verifier)| PendingSignIn {
                state,
                code_verifier,
            }),
            ..Session::default()
        });

        Self {
            config,
            client,
            session,
            renewal: Mutex::new(()),
            diagnostics: DiagnosticsPolicy::default(),
            timeout: Duration::from_mins(1),
        }
    }

    /// Choose how long a request to Atlassian's sign-in service may take. One minute if
    /// it is not set.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Choose how much of a failing token-endpoint response may reach an error.
    ///
    /// A token endpoint's error body echoes the request that produced it, which on
    /// this path is a PKCE verifier and an authorization code, so the default is
    /// [`DiagnosticsPolicy::MetadataOnly`] and the body is not read at all.
    #[must_use]
    pub const fn with_diagnostics(mut self, policy: DiagnosticsPolicy) -> Self {
        self.diagnostics = policy;
        self
    }

    /// Start from a token obtained earlier, such as one read back from storage.
    ///
    /// Any token the manager already held is replaced, and a sign-in that was waiting
    /// for its callback is dropped.
    #[must_use]
    pub fn with_token(mut self, token: AccessToken) -> Self {
        self.session.get_mut().replace(Some(token));
        self
    }

    /// Create an OAuth configuration with a fixed set of scopes and no client secret.
    #[deprecated(
        since = "0.8.0",
        note = "use OAuthConfig::new, which takes the client secret Atlassian requires and your own scopes"
    )]
    pub fn create_atlassian_oauth_config(
        client_id: String,
        redirect_uri: &str,
    ) -> Result<OAuthConfig> {
        let authorization_endpoint = Url::parse("https://auth.atlassian.com/authorize")?;
        let token_endpoint = Url::parse("https://auth.atlassian.com/oauth/token")?;
        let redirect_uri = Url::parse(redirect_uri)?;

        let scopes = vec![
            "read:jira-work".to_string(),
            "write:jira-work".to_string(),
            "read:jira-user".to_string(),
            "read:confluence-content.summary".to_string(),
            "write:confluence-content".to_string(),
            "read:compass".to_string(),
            "write:compass".to_string(),
        ];

        Ok(OAuthConfig {
            client_id,
            client_secret: None,
            authorization_endpoint,
            token_endpoint,
            redirect_uri,
            scopes,
            code_verifier: None,
            state: None,
        })
    }

    /// Refuses a token endpoint that would carry the credential in cleartext.
    ///
    /// The requests guarded by this send the authorization code, the PKCE
    /// verifier, and the refresh token. `OAuthConfig` has public fields and
    /// derives `Deserialize`, so a checked constructor is not enough on its own
    /// -- this runs on the value actually about to be posted to, which is the
    /// same reason [`HostPolicy::check_destination`] re-runs per request.
    ///
    /// There is no loopback escape here, unlike the Jira transport: nothing in
    /// this crate posts to a mock token endpoint, so adding one would only widen
    /// the surface.
    ///
    /// [`HostPolicy::check_destination`]: crate::config::HostPolicy::check_destination
    fn check_token_endpoint(endpoint: &Url) -> Result<()> {
        if !endpoint.username().is_empty() || endpoint.password().is_some() {
            return Err(AtlassianError::config(
                "OAuth token endpoint must not carry credentials in its authority",
            ));
        }

        if endpoint.scheme() != "https" {
            return Err(AtlassianError::config(format!(
                "OAuth token endpoint must be https, but {} was addressed over '{}'",
                endpoint.host_str().unwrap_or("a host-less URL"),
                endpoint.scheme()
            )));
        }

        Ok(())
    }

    /// Generate the URL where the user grants access.
    ///
    /// Carries the parameters Atlassian documents, `prompt=consent` included, and a
    /// PKCE challenge beside them. The state and the verifier are kept for
    /// [`exchange_code_for_token`](Self::exchange_code_for_token), so the same
    /// manager has to finish what it starts. Only the newest URL can be finished, and
    /// [`clear_token`](Self::clear_token) drops that one too.
    pub fn generate_authorization_url(&mut self) -> Result<String> {
        info!("Generating an OAuth authorization URL");

        // Generate PKCE code verifier and challenge
        let code_verifier = Self::generate_code_verifier();
        let code_challenge = Self::generate_code_challenge(code_verifier.expose_secret());

        // Generate state parameter for CSRF protection
        let state = uuid::Uuid::new_v4().to_string();

        self.session.get_mut().pending = Some(PendingSignIn {
            state: state.clone(),
            code_verifier,
        });

        let mut auth_url = self.config.authorization_endpoint.clone();

        let mut query_pairs = auth_url.query_pairs_mut();
        query_pairs.append_pair("client_id", &self.config.client_id);
        query_pairs.append_pair("response_type", "code");
        query_pairs.append_pair("redirect_uri", self.config.redirect_uri.as_str());
        query_pairs.append_pair("scope", &self.config.scopes.join(" "));
        query_pairs.append_pair("state", &state);
        query_pairs.append_pair("code_challenge", &code_challenge);
        query_pairs.append_pair("code_challenge_method", "S256");
        query_pairs.append_pair("audience", "api.atlassian.com");
        query_pairs.append_pair("prompt", "consent");
        drop(query_pairs);

        debug!(
            "Generated an authorization URL for {} scope(s)",
            self.config.scopes.len()
        );
        Ok(auth_url.to_string())
    }

    /// Exchange authorization code for access token
    ///
    /// The code works once, so the first callback that matches the sign-in uses it up,
    /// whether or not the exchange succeeds. After an error, start again with a new
    /// [URL](Self::generate_authorization_url).
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Authentication`] if the callback does not match the sign-in, if
    /// that sign-in has been used or was ended by [`clear_token`](Self::clear_token), if
    /// Atlassian refuses the code, or if a sign-out or another sign-in overtook this one. Otherwise whatever the transport returns.
    pub async fn exchange_code_for_token(
        &self,
        auth_response: AuthorizationResponse,
    ) -> Result<AccessToken> {
        Self::check_token_endpoint(&self.config.token_endpoint)?;
        self.exchange_at(&self.config.token_endpoint, auth_response)
            .await
    }

    /// [`exchange_code_for_token`](Self::exchange_code_for_token), once the endpoint
    /// has been checked.
    async fn exchange_at(
        &self,
        endpoint: &Url,
        auth_response: AuthorizationResponse,
    ) -> Result<AccessToken> {
        info!("Exchanging authorization code for access token");

        let (started, code_verifier) = {
            let mut session = self.session.write().await;
            (session.number, session.claim(&auth_response)?)
        };

        let request = TokenRequest {
            grant_type: "authorization_code",
            client_id: &self.config.client_id,
            client_secret: self.client_secret(),
            code: Some(auth_response.code.expose_secret()),
            redirect_uri: Some(self.config.redirect_uri.as_str()),
            code_verifier: Some(code_verifier.expose_secret()),
            refresh_token: None,
        };
        let access_token = self
            .request_token(endpoint, &request, "Token exchange")
            .await?
            .into_access_token(OAuthTimestamp::now(), None)?;

        self.session
            .write()
            .await
            .in_force(started)?
            .replace(Some(access_token.clone()));

        info!("Successfully obtained access token");
        Ok(access_token)
    }

    /// Get current access token
    pub async fn get_access_token(&self) -> Option<AccessToken> {
        self.session.read().await.token.clone()
    }

    /// Check if current token is valid and not expired
    pub async fn is_token_valid(&self) -> bool {
        self.get_access_token().await.is_some_and(|token| {
            token
                .expires_at
                .is_none_or(|expires_at| OAuthTimestamp::now() < expires_at)
        })
    }

    /// List the sites the current access token reaches.
    ///
    /// The [`id`](AccessibleResource::id) of an entry is the cloud id that
    /// [`AtlassianConfig::gateway_url`](crate::AtlassianConfig::gateway_url) needs.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Authentication`] if there is no token or Atlassian refuses
    /// it. Otherwise whatever the transport returns.
    pub async fn accessible_resources(&self) -> Result<Vec<AccessibleResource>> {
        self.fetch_resources(ACCESSIBLE_RESOURCES_URL).await
    }

    /// Reads the accessible-resources list from `endpoint`.
    async fn fetch_resources(&self, endpoint: &str) -> Result<Vec<AccessibleResource>> {
        let token = self
            .get_access_token()
            .await
            .ok_or_else(|| AtlassianError::auth("No access token to list sites with"))?;
        let response = self
            .client
            .get(endpoint)
            .timeout(self.timeout)
            .bearer_auth(token.access_token.expose_secret())
            .header("Accept", "application/json")
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(map_error_response(
                response,
                FailureContext::new(FailureShape::JiraRest, "Site listing", self.diagnostics),
            )
            .await);
        }
        Ok(response.json().await?)
    }

    /// The configured client secret, exposed for a request body.
    fn client_secret(&self) -> Option<&str> {
        self.config
            .client_secret
            .as_ref()
            .map(SecretString::expose_secret)
    }

    /// Posts `request` to `endpoint` as JSON, the form Atlassian documents.
    async fn request_token(
        &self,
        endpoint: &Url,
        request: &TokenRequest<'_>,
        operation: &'static str,
    ) -> Result<TokenResponse> {
        let response = self
            .client
            .post(endpoint.as_str())
            .timeout(self.timeout)
            .json(request)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(map_error_response(
                response,
                FailureContext::new(FailureShape::OAuthToken, operation, self.diagnostics),
            )
            .await);
        }
        Ok(response.json().await?)
    }

    /// Refresh access token using refresh token
    ///
    /// Atlassian rotates refresh tokens: the returned token carries a new one and
    /// the old one stops working. Persist the result of every call.
    ///
    /// Calls that overlap share one renewal: a call that waited for another returns the
    /// token that one obtained, because the refresh token it meant to use is spent.
    ///
    /// Do not drop the future halfway, as a deadline around it would: Atlassian can have
    /// retired the old refresh token by then, and the new one would be lost. Set a limit
    /// with [`with_timeout`](Self::with_timeout) instead.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Authentication`] if there is no token to refresh, if Atlassian
    /// refuses it, or if [`clear_token`](Self::clear_token) or a new sign-in ended the
    /// session meanwhile. The renewed token is discarded then, so that it cannot be
    /// saved after a sign-out. Otherwise whatever the transport returns.
    pub async fn refresh_token(&self) -> Result<AccessToken> {
        Self::check_token_endpoint(&self.config.token_endpoint)?;
        self.refresh_at(&self.config.token_endpoint).await
    }

    /// [`refresh_token`](Self::refresh_token), once the endpoint has been checked.
    async fn refresh_at(&self, endpoint: &Url) -> Result<AccessToken> {
        info!("Refreshing access token");

        let missing = || AtlassianError::auth("No current token to refresh");
        let seen = self.session.read().await.clone();
        let seen_token = seen.token.ok_or_else(missing)?;
        let _renewal = self.renewal.lock().await;
        let current_token = {
            let mut session = self.session.write().await;
            session.in_force(seen.number)?.token.clone()
        };
        let current_token = current_token.ok_or_else(missing)?;
        if !current_token.is_same_as(&seen_token) {
            debug!("Another call renewed the access token meanwhile");
            return Ok(current_token);
        }

        let refresh_token = current_token
            .refresh_token
            .ok_or_else(|| AtlassianError::auth("No refresh token available"))?;

        let request = TokenRequest {
            grant_type: "refresh_token",
            client_id: &self.config.client_id,
            client_secret: self.client_secret(),
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: Some(refresh_token.expose_secret()),
        };
        let response = self
            .request_token(endpoint, &request, "Token refresh")
            .await?;
        let access_token =
            response.into_access_token(OAuthTimestamp::now(), Some(refresh_token))?;

        self.session.write().await.in_force(seen.number)?.token = Some(access_token.clone());

        info!("Successfully refreshed access token");
        Ok(access_token)
    }

    /// Generate PKCE code verifier
    fn generate_code_verifier() -> SecretString {
        use rand::RngExt;
        const CHARSET: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
        let mut rng = rand::rng();
        let verifier: String = (0..128)
            .map(|_| {
                let idx = rng.random_range(0..CHARSET.len());
                CHARSET[idx] as char
            })
            .collect();
        SecretString::from(verifier)
    }

    /// Generate PKCE code challenge from verifier
    fn generate_code_challenge(code_verifier: &str) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(code_verifier.as_bytes());
        base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(digest)
    }

    /// Clear stored token
    ///
    /// Ends the session as a whole: a refresh or a code exchange under way fails, and the
    /// callback of a URL generated earlier is refused.
    pub async fn clear_token(&self) {
        self.session.write().await.replace(None);
        info!("Cleared stored access token");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_endpoint_body_is_withheld_unless_the_caller_asks_for_it() {
        // A token endpoint's error body echoes the request, and on this path the
        // request carries the PKCE verifier and the authorization code.
        let config = OAuthConfig::new(
            "test-client-id",
            "test-secret",
            "http://localhost:8080/callback",
            ["read:jira-work"],
        )
        .unwrap();
        let manager = AuthManager::new(config);

        assert_eq!(manager.diagnostics, DiagnosticsPolicy::MetadataOnly);
        assert_eq!(
            manager
                .with_diagnostics(DiagnosticsPolicy::IncludeBody)
                .diagnostics,
            DiagnosticsPolicy::IncludeBody
        );
    }

    #[test]
    fn a_cleartext_token_endpoint_is_refused_before_the_verifier_is_sent() {
        // This request carries the authorization code and the PKCE verifier, so
        // the refusal has to happen before the POST, not at construction: the
        // fields are public and the type deserializes.
        for endpoint in [
            "http://auth.atlassian.com/oauth/token",
            "http://127.0.0.1:8080/oauth/token",
        ] {
            let error = AuthManager::check_token_endpoint(&Url::parse(endpoint).unwrap())
                .expect_err("a cleartext token endpoint must be refused");
            let rendered = error.to_string();
            assert!(rendered.contains("must be https"), "error was: {rendered}");
        }

        AuthManager::check_token_endpoint(
            &Url::parse("https://auth.atlassian.com/oauth/token").unwrap(),
        )
        .expect("the real token endpoint must still be accepted");
    }

    #[test]
    fn a_token_endpoint_carrying_credentials_is_refused() {
        let error = AuthManager::check_token_endpoint(
            &Url::parse("https://user:p4ssw0rd-CANARY@auth.atlassian.com/oauth/token").unwrap(),
        )
        .expect_err("userinfo in the token endpoint must be refused");

        let rendered = error.to_string();
        assert!(
            !rendered.contains("p4ssw0rd-CANARY"),
            "error echoed the credential: {rendered}"
        );
    }

    fn manager() -> AuthManager {
        AuthManager::new(
            OAuthConfig::new(
                "test-client-id",
                "client-s3cr3t",
                "https://app.example.com/callback",
                ["read:jira-work"],
            )
            .unwrap()
            .with_offline_access()
            .with_offline_access(),
        )
    }

    /// What Atlassian calls the redirect URI with after the user grants access at `url`.
    fn callback_of(url: &str) -> AuthorizationResponse {
        let url = Url::parse(url).unwrap();
        let state = url.query_pairs().find(|(name, _)| name == "state");
        AuthorizationResponse {
            code: SecretString::from("the-code"),
            state: state.map(|(_, state)| state.into_owned()),
        }
    }

    #[test]
    fn the_authorization_url_carries_every_documented_parameter() {
        let mut manager = manager();
        let url = Url::parse(&manager.generate_authorization_url().unwrap()).unwrap();
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

        assert_eq!(url.host_str(), Some("auth.atlassian.com"));
        assert_eq!(url.path(), "/authorize");
        for (name, value) in [
            ("audience", "api.atlassian.com"),
            ("client_id", "test-client-id"),
            ("scope", "read:jira-work offline_access"),
            ("redirect_uri", "https://app.example.com/callback"),
            ("response_type", "code"),
            ("prompt", "consent"),
        ] {
            assert_eq!(query.get(name).map(String::as_str), Some(value), "{name}");
        }
        let pending = manager.session.get_mut().pending.take().unwrap();
        assert_eq!(query.get("state"), Some(&pending.state));
        assert!(!url.as_str().contains("s3cr3t"));
    }

    #[tokio::test]
    async fn a_token_request_is_json_and_carries_the_client_secret() {
        use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

        let mock = JiraMock::start().await;
        mock.stub(
            "POST",
            "/oauth/token",
            Step::json(
                200,
                // As documented, with no `token_type`.
                &serde_json::json!({"access_token": "at-2", "expires_in": 3600,
                                    "scope": "read:jira-work", "refresh_token": "rt-2"}),
            ),
        )
        .await;
        let manager = manager();
        let endpoint = Url::parse(&mock.url("/oauth/token")).unwrap();
        let request = TokenRequest {
            grant_type: "refresh_token",
            client_id: &manager.config.client_id,
            client_secret: manager.client_secret(),
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: Some("rt-1"),
        };

        let response = manager
            .request_token(&endpoint, &request, "Token refresh")
            .await
            .unwrap();

        assert_eq!(response.token_type, "Bearer");
        assert_eq!(response.refresh_token.unwrap().expose_secret(), "rt-2");
        let sent = mock.journal().await.remove(0);
        assert_eq!(
            sent.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            sent.body_json(),
            Some(serde_json::json!({
                "grant_type": "refresh_token",
                "client_id": "test-client-id",
                "client_secret": "client-s3cr3t",
                "refresh_token": "rt-1"
            }))
        );
    }

    #[tokio::test]
    async fn a_sign_in_goes_from_the_callback_to_a_refreshed_token() {
        use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

        let mock = JiraMock::start().await;
        // The replies as documented: the second one rotates the refresh token.
        let reply = |access: &str, refresh: &str| {
            Step::json(
                200,
                &serde_json::json!({"access_token": access, "expires_in": 3600,
                                    "scope": "read:jira-work", "refresh_token": refresh}),
            )
        };
        mock.script(
            "POST",
            "/oauth/token",
            vec![reply("at-1", "rt-1"), reply("at-2", "rt-2")],
        )
        .await;
        let endpoint = Url::parse(&mock.url("/oauth/token")).unwrap();
        let mut manager = manager();
        assert!(manager.refresh_at(&endpoint).await.is_err(), "no token yet");
        let url = manager.generate_authorization_url().unwrap();
        let mut forged = callback_of(&url);
        forged.state = Some("forged".to_string());

        let forged = manager.exchange_at(&endpoint, forged).await;
        assert!(forged.unwrap_err().to_string().contains("CSRF"));
        assert!(mock.journal().await.is_empty());

        let first = manager
            .exchange_at(&endpoint, callback_of(&url))
            .await
            .unwrap();
        assert_eq!(first.access_token.expose_secret(), "at-1");
        assert!(manager.is_token_valid().await);
        let second = manager.refresh_at(&endpoint).await.unwrap();
        assert_eq!(second.refresh_token.unwrap().expose_secret(), "rt-2");
        let held = manager.get_access_token().await.unwrap();
        assert_eq!(held.access_token.expose_secret(), "at-2");

        let sent: Vec<_> = mock
            .journal()
            .await
            .iter()
            .map(|request| request.body_json().unwrap())
            .collect();
        assert_eq!(sent[0]["grant_type"], "authorization_code");
        assert_eq!(sent[0]["code"], "the-code");
        assert_eq!(sent[0]["redirect_uri"], "https://app.example.com/callback");
        assert_eq!(sent[1]["grant_type"], "refresh_token");
        assert_eq!(sent[1]["refresh_token"], "rt-1");
    }

    /// A manager that holds `at-1`, and an endpoint that answers with `at-2` and then
    /// `at-3`, each with the refresh token of the same number.
    async fn rotating() -> (
        AuthManager,
        threatflux_atlassian_testkit::jira_mock::JiraMock,
        Url,
    ) {
        use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

        let mock = JiraMock::start().await;
        let replies = [2, 3].map(|number| {
            Step::json(
                200,
                &serde_json::json!({"access_token": format!("at-{number}"), "expires_in": 3600,
                                    "refresh_token": format!("rt-{number}")}),
            )
        });
        mock.script("POST", "/oauth/token", replies.to_vec()).await;
        let endpoint = Url::parse(&mock.url("/oauth/token")).unwrap();
        let first: TokenResponse = serde_json::from_value(
            serde_json::json!({"access_token": "at-1", "refresh_token": "rt-1"}),
        )
        .unwrap();
        let first = first.into_access_token(OAuthTimestamp::now(), None);
        (manager().with_token(first.unwrap()), mock, endpoint)
    }

    #[tokio::test]
    async fn overlapping_refreshes_spend_a_rotating_token_once() {
        let (manager, mock, endpoint) = rotating().await;

        let (one, two) = tokio::join!(manager.refresh_at(&endpoint), manager.refresh_at(&endpoint));
        for token in [one.unwrap(), two.unwrap()] {
            assert_eq!(token.access_token.expose_secret(), "at-2");
            assert_eq!(token.refresh_token.unwrap().expose_secret(), "rt-2");
        }
        // A later call is a renewal of its own.
        let third = manager.refresh_at(&endpoint).await.unwrap();
        assert_eq!(third.access_token.expose_secret(), "at-3");

        let sent: Vec<_> = mock
            .journal()
            .await
            .iter()
            .map(|request| request.body_json().unwrap()["refresh_token"].clone())
            .collect();
        assert_eq!(sent, ["rt-1", "rt-2"]);
    }

    #[tokio::test]
    async fn a_renewal_that_keeps_the_access_token_is_still_seen() {
        let (manager, mock, endpoint) = rotating().await;
        let held = manager.refresh_at(&endpoint).await.unwrap();
        let mut renewed = held.clone();
        renewed.refresh_token = Some(SecretString::from("rt-other"));
        assert!(!renewed.is_same_as(&held));
        assert!(held.is_same_as(&held.clone()));

        // The refresh reads the session, then waits for the renewal under way here.
        let under_way = manager.renewal.lock().await;
        let renew = async {
            manager.session.write().await.token = Some(renewed);
            drop(under_way);
        };
        let (seen, ()) = tokio::join!(manager.refresh_at(&endpoint), renew);

        let seen = seen.unwrap().refresh_token.unwrap();
        assert_eq!(seen.expose_secret(), "rt-other");
        assert_eq!(mock.journal().await.len(), 1);
    }

    #[tokio::test]
    async fn a_token_endpoint_that_never_answers_blocks_nobody_for_good() {
        use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

        let (manager, _mock, _endpoint) = rotating().await;
        let manager = manager.with_timeout(Duration::from_millis(100));
        let silent = JiraMock::start().await;
        let late = Step::json(200, &serde_json::json!({})).delay(Duration::from_secs(30));
        silent.stub("POST", "/oauth/token", late).await;
        let endpoint = Url::parse(&silent.url("/oauth/token")).unwrap();

        let both =
            async { tokio::join!(manager.refresh_at(&endpoint), manager.refresh_at(&endpoint)) };
        let (one, two) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("neither waits for the endpoint");

        assert!(one.is_err());
        assert!(two.is_err());
    }

    #[tokio::test]
    async fn a_refresh_that_a_sign_out_or_a_sign_in_overtakes_is_discarded() {
        let superseded = |outcome: Result<AccessToken>| {
            let error = outcome.expect_err("the session ended").to_string();
            assert!(error.contains("superseded"), "{error}");
        };

        // One refresh is at the server and another waits for it.
        let (manager, mock, endpoint) = rotating().await;
        let (sent, waiting, ()) = tokio::join!(
            manager.refresh_at(&endpoint),
            manager.refresh_at(&endpoint),
            manager.clear_token()
        );
        superseded(sent);
        superseded(waiting);
        assert!(manager.get_access_token().await.is_none());
        assert_eq!(mock.journal().await.len(), 1);

        let (manager, _mock, endpoint) = rotating().await;
        let other: TokenResponse =
            serde_json::from_value(serde_json::json!({"access_token": "other"})).unwrap();
        let other = other.into_access_token(OAuthTimestamp::now(), None).ok();
        let sign_in = async { manager.session.write().await.replace(other) };
        let (sent, ()) = tokio::join!(manager.refresh_at(&endpoint), sign_in);
        superseded(sent);
        let held = manager.get_access_token().await.unwrap();
        assert_eq!(held.access_token.expose_secret(), "other");
    }

    #[tokio::test]
    async fn a_sign_in_that_a_sign_out_overtakes_is_discarded() {
        let (mut manager, _mock, endpoint) = rotating().await;
        let callback = callback_of(&manager.generate_authorization_url().unwrap());

        let (signed_in, ()) = tokio::join!(
            manager.exchange_at(&endpoint, callback),
            manager.clear_token()
        );

        assert!(signed_in.unwrap_err().to_string().contains("superseded"));
        assert!(manager.get_access_token().await.is_none());
    }

    /// Asserts that `callback` is refused with `reason`, before a token is asked for.
    async fn assert_refused(
        manager: &AuthManager,
        (mock, endpoint): (&threatflux_atlassian_testkit::jira_mock::JiraMock, &Url),
        callback: AuthorizationResponse,
        reason: &str,
    ) {
        let asked = mock.journal().await.len();
        let error = manager.exchange_at(endpoint, callback).await.unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
        assert_eq!(mock.journal().await.len(), asked);
    }

    #[tokio::test]
    async fn a_callback_that_arrives_after_a_sign_out_is_refused() {
        let (mut manager, mock, endpoint) = rotating().await;
        let stale = manager.generate_authorization_url().unwrap();
        manager.clear_token().await;

        let server = (&mock, &endpoint);
        assert_refused(&manager, server, callback_of(&stale), "No state").await;
        assert!(manager.get_access_token().await.is_none());

        // The stale callback cannot complete the next sign-in either.
        let fresh = manager.generate_authorization_url().unwrap();
        assert_refused(&manager, server, callback_of(&stale), "Invalid state").await;
        assert!(manager.get_access_token().await.is_none());

        let token = manager.exchange_at(&endpoint, callback_of(&fresh)).await;
        assert_eq!(token.unwrap().access_token.expose_secret(), "at-2");
        assert!(manager.is_token_valid().await);

        // A completed sign-in is not completed twice.
        assert_refused(&manager, server, callback_of(&fresh), "No state").await;
        assert!(manager.is_token_valid().await);
    }

    #[tokio::test]
    async fn overlapping_callbacks_send_the_code_once() {
        use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

        let mock = JiraMock::start().await;
        let late = Step::json(200, &serde_json::json!({"access_token": "at-1"}))
            .delay(Duration::from_millis(200));
        mock.stub("POST", "/oauth/token", late).await;
        let endpoint = Url::parse(&mock.url("/oauth/token")).unwrap();
        let mut manager = manager();
        let url = manager.generate_authorization_url().unwrap();

        let (one, two) = tokio::join!(
            manager.exchange_at(&endpoint, callback_of(&url)),
            manager.exchange_at(&endpoint, callback_of(&url))
        );

        assert_eq!(one.unwrap().access_token.expose_secret(), "at-1");
        assert!(two.unwrap_err().to_string().contains("No state"));
        assert_eq!(mock.journal().await.len(), 1);
        assert!(manager.is_token_valid().await);
    }

    #[tokio::test]
    async fn a_restored_token_outlives_the_sign_in_begun_before_it() {
        let (mut manager, mock, endpoint) = rotating().await;
        let stale = manager.generate_authorization_url().unwrap();
        let held = manager.get_access_token().await.unwrap();
        let manager = manager.with_token(held);

        assert_refused(
            &manager,
            (&mock, &endpoint),
            callback_of(&stale),
            "No state",
        )
        .await;
        assert!(manager.get_access_token().await.is_some());
    }

    #[tokio::test]
    async fn a_sign_in_can_be_finished_from_its_saved_state_and_verifier() {
        let (_, mock, endpoint) = rotating().await;
        let mut config = manager().config;
        config.state = Some("saved-state".to_string());
        config.code_verifier = Some(SecretString::from("saved-verifier"));
        let manager = AuthManager::new(config);

        let callback = AuthorizationResponse {
            code: SecretString::from("the-code"),
            state: Some("saved-state".to_string()),
        };
        manager.exchange_at(&endpoint, callback).await.unwrap();

        let sent = mock.journal().await.remove(0).body_json().unwrap();
        assert_eq!(sent["code_verifier"], "saved-verifier");
    }

    #[tokio::test]
    async fn a_token_request_is_not_carried_to_a_redirect() {
        use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

        let mock = JiraMock::start().await;
        let elsewhere = JiraMock::start().await;
        let redirect = Step::raw(307, b"", "text/plain").header("Location", &elsewhere.url("/x"));
        mock.stub("POST", "/oauth/token", redirect).await;
        let manager = manager();
        let request = TokenRequest {
            grant_type: "refresh_token",
            client_id: "test-client-id",
            client_secret: manager.client_secret(),
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: Some("rt-1"),
        };

        let endpoint = Url::parse(&mock.url("/oauth/token")).unwrap();
        let result = manager
            .request_token(&endpoint, &request, "Token refresh")
            .await;

        assert!(result.is_err());
        assert!(elsewhere.journal().await.is_empty());
    }

    #[tokio::test]
    async fn a_callback_is_refused_when_there_is_no_state_to_check() {
        let mut config = manager().config;
        config.code_verifier = Some(SecretString::from("verifier"));
        let manager = AuthManager::new(config);

        let error = manager
            .exchange_code_for_token(AuthorizationResponse {
                code: SecretString::from("code"),
                state: Some("forged".to_string()),
            })
            .await
            .unwrap_err();

        assert!(error.to_string().contains("No state"), "{error}");
    }

    #[tokio::test]
    async fn the_sites_a_token_reaches_are_listed_with_that_token() {
        use threatflux_atlassian_testkit::jira_mock::{JiraMock, Step};

        let mock = JiraMock::start().await;
        mock.stub(
            "GET",
            "/oauth/token/accessible-resources",
            Step::json(
                200,
                &serde_json::json!([{
                    "id": "1324a887-45db-1bf4-1e99-ef0ff456d421",
                    "name": "Site name",
                    "url": "https://your-domain.atlassian.net",
                    "scopes": ["write:jira-work", "read:jira-user"],
                    "avatarUrl": "https://site-admin-avatar-cdn.example/240/flag.png"
                }]),
            ),
        )
        .await;
        let endpoint = mock.url("/oauth/token/accessible-resources");
        assert!(manager().fetch_resources(&endpoint).await.is_err());

        let token: AccessToken = serde_json::from_value(serde_json::json!({
            "access_token": "at-1", "token_type": "Bearer"
        }))
        .unwrap();
        let sites = manager()
            .with_token(token)
            .fetch_resources(&endpoint)
            .await
            .unwrap();

        assert_eq!(sites[0].id, "1324a887-45db-1bf4-1e99-ef0ff456d421");
        assert_eq!(sites[0].scopes.len(), 2);
        let sent = mock.journal().await;
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].headers.get("authorization").map(String::as_str),
            Some("Bearer at-1")
        );
    }

    #[test]
    fn test_oauth_config_creation() {
        let config = OAuthConfig::new(
            "test-client-id",
            "test-secret",
            "http://localhost:8080/callback",
            ["read:jira-work"],
        )
        .unwrap();

        assert_eq!(config.client_id, "test-client-id");
        assert!(config.scopes.contains(&"read:jira-work".to_string()));
        assert!(config
            .authorization_endpoint
            .as_str()
            .contains("auth.atlassian.com"));
    }

    #[test]
    fn test_access_token_deserialization() {
        // This test used to round-trip an `AccessToken` through
        // `serde_json::to_string`, which made "a bearer token can be serialized"
        // a de-facto contract of this crate. The contract is withdrawn: the read
        // direction is what a token endpoint response and a stored token need,
        // and it is asserted here; the write direction no longer compiles, which
        // `SecretString`'s own `compile_fail` doctest pins.
        let expires_at: OAuthTimestamp = "2026-11-21T06:00:00.123Z".parse().unwrap();
        let deserialized: AccessToken = serde_json::from_value(serde_json::json!({
            "access_token": "test-token",
            "token_type": "Bearer",
            "expires_at": "2026-11-21T07:00:00.123+01:00",
            "refresh_token": "refresh-token",
            "scope": "read:jira-work",
        }))
        .unwrap();

        assert_eq!(deserialized.access_token.expose_secret(), "test-token");
        assert_eq!(deserialized.token_type, "Bearer");
        assert_eq!(
            deserialized.refresh_token.as_ref().unwrap().expose_secret(),
            "refresh-token"
        );
        assert_eq!(deserialized.scope.as_deref(), Some("read:jira-work"));
        assert_eq!(deserialized.expires_at, Some(expires_at));
    }

    #[test]
    fn access_token_accepts_legacy_timestamp_range_and_precision() {
        for (wire, expected) in [
            ("-262143-01-01T00:00:00Z", (-8_334_601_228_800, 0)),
            (
                "+262142-12-31T23:59:60.999999999Z",
                (8_210_266_876_799, 1_999_999_999),
            ),
            (" 1970-1-1 0: 59:59.123456789987 +0100 ", (-1, 123_456_789)),
            ("1970-01-01t00:59:60.123456789+01:00", (-1, 1_123_456_789)),
            ("1969-12-31T23:59:60.123456789 UTC", (-1, 1_123_456_789)),
            (
                "+262142-12-31T23:59:59.999999999Z",
                (8_210_266_876_799, 999_999_999),
            ),
            ("-262143-01-01T00:01:00+00:01", (-8_334_601_228_800, 0)),
        ] {
            let token: AccessToken = serde_json::from_value(serde_json::json!({
                "access_token": "test-token",
                "token_type": "Bearer",
                "expires_at": wire,
            }))
            .unwrap_or_else(|err| panic!("failed to deserialize {wire}: {err}"));
            assert_eq!(
                token.expires_at.unwrap().to_unix_parts(),
                expected,
                "{wire}"
            );
        }
        for invalid in [
            "-262143-01-01T00:00:00+00:01",
            "+262142-12-31T23:59:59-00:01",
            "+262143-01-01T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2024-01-01T00:00:00+24:00",
        ] {
            assert!(invalid.parse::<OAuthTimestamp>().is_err(), "{invalid}");
        }
        assert!(
            "1969-12-31T23:59:60.999999999Z"
                .parse::<OAuthTimestamp>()
                .unwrap()
                < "1970-01-01T00:00:00Z".parse::<OAuthTimestamp>().unwrap()
        );
    }

    #[test]
    fn token_lifetimes_must_fit_the_timestamp_range() {
        let now = "2026-11-21T06:00:00.123456789Z".parse().unwrap();
        let expected = "2026-11-21T06:01:00.123456789Z".parse().unwrap();
        let response = |expires_in| TokenResponse {
            access_token: SecretString::new("test-token"),
            token_type: "Bearer".to_owned(),
            expires_in,
            refresh_token: None,
            scope: Some("read:jira-work".to_owned()),
        };
        let no_expiration = response(None).into_access_token(now, None).unwrap();
        assert_eq!(no_expiration.expires_at, None);
        assert!(no_expiration.refresh_token.is_none());

        let refreshed = response(Some(60))
            .into_access_token(now, Some(SecretString::new("previous-refresh-token")))
            .unwrap();
        assert_eq!(refreshed.expires_at, Some(expected));
        assert_eq!(refreshed.access_token.expose_secret(), "test-token");
        assert_eq!(refreshed.token_type, "Bearer");
        assert_eq!(refreshed.scope.as_deref(), Some("read:jira-work"));
        assert_eq!(
            refreshed.refresh_token.as_ref().unwrap().expose_secret(),
            "previous-refresh-token"
        );

        let rotated = TokenResponse {
            refresh_token: Some(SecretString::new("rotated-refresh-token")),
            ..response(Some(60))
        }
        .into_access_token(now, refreshed.refresh_token)
        .unwrap();
        assert_eq!(
            rotated.refresh_token.unwrap().expose_secret(),
            "rotated-refresh-token"
        );
        assert!(response(Some(i64::MAX.unsigned_abs()))
            .into_access_token(now, None)
            .is_err());
        assert!(response(Some(u64::MAX))
            .into_access_token(now, None)
            .is_err());
    }

    #[tokio::test]
    async fn token_validity_checks_the_expiration_instant() {
        let manager = AuthManager::new(
            OAuthConfig::new(
                "test-client-id",
                "test-secret",
                "https://example.com/callback",
                ["read:jira-work"],
            )
            .unwrap(),
        );
        assert!(!manager.is_token_valid().await);
        for (expires_at, valid) in [
            (None, true),
            (Some(OAuthTimestamp::MIN), false),
            (Some(OAuthTimestamp::MAX), true),
        ] {
            manager.session.write().await.token = Some(AccessToken {
                access_token: SecretString::new("test-token"),
                token_type: "Bearer".to_owned(),
                expires_at,
                refresh_token: None,
                scope: None,
            });
            assert_eq!(manager.is_token_valid().await, valid);
        }
    }

    #[test]
    fn test_access_token_debug_does_not_print_the_credentials() {
        let token: AccessToken = serde_json::from_value(serde_json::json!({
            "access_token": "at-s3cr3t",
            "token_type": "Bearer",
            "refresh_token": "rt-s3cr3t",
        }))
        .unwrap();

        let rendered = format!("{token:?}");

        assert!(!rendered.contains("at-s3cr3t"), "rendered: {rendered}");
        assert!(!rendered.contains("rt-s3cr3t"), "rendered: {rendered}");
        assert!(rendered.contains("Bearer"), "rendered: {rendered}");
    }

    #[test]
    fn test_an_oauth_config_debug_does_not_print_the_code_verifier() {
        // The verifier is what binds an authorization code to this client, so a
        // config dumped into a log is a config whose PKCE protection is gone.
        let mut manager = AuthManager::new(
            OAuthConfig::new(
                "test-client-id",
                "test-secret",
                "http://localhost:8080/callback",
                ["read:jira-work"],
            )
            .unwrap(),
        );
        manager.generate_authorization_url().unwrap();

        let pending = manager.session.get_mut().pending.clone();
        let verifier = pending.expect("the flow stores a verifier").code_verifier;
        let mut config = manager.config.clone();
        config.code_verifier = Some(verifier.clone());
        let verifier = verifier.expose_secret().to_string();
        let rendered = format!("{config:?} {manager:?}");

        assert!(!rendered.contains(&verifier), "rendered: {rendered}");
        assert!(rendered.contains("test-client-id"), "rendered: {rendered}");
    }

    #[test]
    fn test_an_authorization_code_is_not_printed_either() {
        let response: AuthorizationResponse = serde_json::from_value(serde_json::json!({
            "code": "authcode-s3cr3t",
            "state": "csrf-state",
        }))
        .unwrap();

        let rendered = format!("{response:?}");

        assert_eq!(response.code.expose_secret(), "authcode-s3cr3t");
        assert!(
            !rendered.contains("authcode-s3cr3t"),
            "rendered: {rendered}"
        );
        assert!(rendered.contains("csrf-state"), "rendered: {rendered}");
    }

    #[test]
    fn test_a_token_endpoint_response_parses_into_the_secret_type() {
        let response: TokenResponse = serde_json::from_value(serde_json::json!({
            "access_token": "at-1",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "rt-1",
            "scope": "read:jira-work",
        }))
        .unwrap();

        assert_eq!(response.access_token.expose_secret(), "at-1");
        assert_eq!(
            response.refresh_token.as_ref().unwrap().expose_secret(),
            "rt-1"
        );
        assert!(
            !format!("{response:?}").contains("at-1"),
            "the response prints its own token"
        );
    }

    #[test]
    fn test_pkce_generation() {
        let _auth_manager = AuthManager::new(
            OAuthConfig::new(
                "test",
                "test-secret",
                "http://localhost:8080/callback",
                ["read:jira-work"],
            )
            .unwrap(),
        );

        let code_verifier = AuthManager::generate_code_verifier();
        let exposed = code_verifier.expose_secret();
        assert!(exposed.len() >= 43 && exposed.len() <= 128);
        assert!(
            !format!("{code_verifier:?}").contains(exposed),
            "the verifier prints itself"
        );

        let code_challenge = AuthManager::generate_code_challenge(exposed);
        assert_eq!(code_challenge.len(), 43); // Base64 URL-safe encoded SHA256 hash
    }
}
