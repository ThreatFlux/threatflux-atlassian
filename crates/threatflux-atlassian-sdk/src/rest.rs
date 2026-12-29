//! What the typed product modules share: reading replies, and pages by offset.

use std::collections::BTreeMap;

use reqwest::header::{HeaderMap, HeaderValue, ACCEPT};
use reqwest::Response;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use tracing::error;

use crate::adf::RichText;
use crate::client::{Transport, TransportRequest};
use crate::error::{AtlassianError, Result};

/// A page that can tell whether the server answered the page it was asked for.
///
/// Atlassian has had lists that hand the same cursor out again or ignore the
/// offset (CONFCLOUD-81834 is one). A caller that loops over such a list would
/// never finish, and would collect the same items over and over.
pub trait Page {
    /// Whether this page leads back to the request it answers. `sent` gives a value
    /// the request carried, in its query or its JSON body.
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool;
}

/// Whether the page after this one is the one that was asked for.
pub fn repeats(next: Option<&str>, sent: Option<&str>) -> bool {
    next.is_some() && next == sent
}

/// Whether a page that holds items starts before the offset that was asked for.
pub fn starts_too_early(start: Option<u64>, items: usize, sent: Option<String>) -> bool {
    let asked = sent.and_then(|sent| sent.parse::<u64>().ok());
    items > 0 && start.zip(asked).is_some_and(|(start, asked)| start < asked)
}

impl<T> Page for OffsetPage<T> {
    fn is_stuck(&self, sent: &dyn Fn(&str) -> Option<String>) -> bool {
        starts_too_early(self.start_at, self.values.len(), sent("startAt"))
    }
}

impl Transport {
    /// Sends a read of one page, and refuses a page that does not lead onwards.
    pub(crate) async fn fetch_page<T: DeserializeOwned + Page>(
        &self,
        request: TransportRequest<'_>,
    ) -> Result<T> {
        let sent = request.sent();
        let page: T = self.fetch(request).await?;
        if page.is_stuck(&sent) {
            return Err(AtlassianError::jira_api(
                "the list did not advance to the page it was asked for, so reading on would repeat it",
                None,
            ));
        }
        Ok(page)
    }

    /// Sends a read and parses what it answered with.
    pub(crate) async fn fetch<T: DeserializeOwned>(
        &self,
        request: TransportRequest<'_>,
    ) -> Result<T> {
        Ok(self.send(request).await?.json().await?)
    }

    /// Sends a write and parses what it answered with.
    ///
    /// Atlassian has made the change by the time the body is read, so a body that
    /// cannot be parsed is reported as what it is: a change with no result to show.
    pub(crate) async fn store<T: DeserializeOwned>(
        &self,
        request: TransportRequest<'_>,
    ) -> Result<T> {
        read_accepted(self.send(request).await?).await
    }

    /// Sends a request whose reply carries nothing worth returning.
    pub(crate) async fn apply(&self, request: TransportRequest<'_>) -> Result<()> {
        self.send(request).await?;
        Ok(())
    }

    /// Sends a read and returns its body as it arrived.
    pub(crate) async fn download(&self, request: TransportRequest<'_>) -> Result<Vec<u8>> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("*/*"));
        let response = self.send(request.headers(headers)).await?;
        Ok(response.bytes().await?.to_vec())
    }
}

/// Reads the reply to a write that Atlassian has made.
pub async fn read_accepted<T: DeserializeOwned>(response: Response) -> Result<T> {
    let status = response.status().as_u16();
    let reply = response.json().await;
    reply.map_err(|cause| accepted_but_unread(status, cause))
}

/// The error for a write that Atlassian made and whose reply is lost.
///
/// It says so itself, because a caller that took it for a failed write would make the
/// change twice.
pub fn accepted_but_unread(status: u16, cause: reqwest::Error) -> AtlassianError {
    // Converted first, because the cause names the address with its query.
    let cause = AtlassianError::from(cause);
    let message = format!("Atlassian accepted a write with HTTP {status} but its reply could not be read, so do not send it again blindly: {cause}");
    error!("{message}");
    AtlassianError::Http {
        message,
        status_code: Some(status),
        diagnostics: None,
    }
}

/// Puts `text` into `body` under `member`, in the ADF form v3 takes.
///
/// Every typed write of rich text goes through this or through
/// [`RichText::into_wire`] directly, so none of them can send a document that was
/// not validated.
pub fn set_rich_text(body: &mut Value, member: &str, text: Option<&RichText>) -> Result<()> {
    if let Some(text) = text {
        body[member] = serde_json::to_value(text.clone().into_wire()?)?;
    }
    Ok(())
}

/// Reads an id that Atlassian writes as text in one reply and a number in another.
pub fn id_as_text<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Id {
        Text(String),
        Number(u64),
    }
    Ok(match Id::deserialize(deserializer)? {
        Id::Text(id) => id,
        Id::Number(id) => id.to_string(),
    })
}

/// The offset after a page of `len` items at `start`, or `None` at the end.
///
/// An empty page ends the list, and so does one that does not say where it starts:
/// counting that one from 0 would send a caller back to the same page forever.
pub fn next_offset(
    start: Option<u64>,
    len: usize,
    total: Option<u64>,
    last: Option<bool>,
) -> Option<u64> {
    let next = start?.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
    let finished = len == 0 || last.unwrap_or_else(|| total.is_some_and(|total| next >= total));
    (!finished).then_some(next)
}

/// Reads `null` as an empty collection.
///
/// Atlassian writes an unset list as `null` in some replies and leaves it out of
/// others, and both mean the same thing.
pub fn null_as_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// One page of a list that is read by offset.
///
/// Ask for the next page with the offset [`next_start_at`](Self::next_start_at)
/// gives, until it gives none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", bound(deserialize = "T: Deserialize<'de>"))]
#[non_exhaustive]
pub struct OffsetPage<T> {
    /// The items on this page.
    #[serde(default, deserialize_with = "null_as_default")]
    pub values: Vec<T>,
    /// Offset of the first item on this page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_at: Option<u64>,
    /// The page size Atlassian applied, which can be lower than the one asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u64>,
    /// How many items there are in all, where Atlassian says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    /// Whether this is the last page, where Atlassian says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_last: Option<bool>,
    /// Members this crate does not model, kept as Atlassian sent them.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

impl<T> OffsetPage<T> {
    /// The offset of the next page, or `None` once there is nothing left to read.
    ///
    #[must_use]
    pub fn next_start_at(&self) -> Option<u64> {
        next_offset(self.start_at, self.values.len(), self.total, self.is_last)
    }
}

#[cfg(test)]
mod tests {
    use super::OffsetPage;
    use serde_json::json;

    fn next(page: serde_json::Value) -> Option<u64> {
        serde_json::from_value::<OffsetPage<u64>>(page)
            .expect("a page")
            .next_start_at()
    }

    #[test]
    fn the_next_offset_follows_the_items_served() {
        for (page, expected) in [
            // The server applied a smaller page than was asked for.
            (
                json!({"startAt": 10, "maxResults": 50, "isLast": false, "values": [1, 2]}),
                Some(12),
            ),
            (json!({"startAt": 0, "total": 3, "values": [1, 2]}), Some(2)),
            (json!({"startAt": 1, "total": 3, "values": [1, 2]}), None),
            (
                json!({"startAt": 0, "total": 9, "isLast": true, "values": [1]}),
                None,
            ),
            (json!({"startAt": 4, "isLast": false, "values": []}), None),
            (json!({"startAt": 0, "values": [1]}), Some(1)),
            // Without an offset the next one is unknown, not 1.
            (json!({"isLast": false, "values": [1]}), None),
        ] {
            assert_eq!(next(page.clone()), expected, "{page}");
        }
    }
}
