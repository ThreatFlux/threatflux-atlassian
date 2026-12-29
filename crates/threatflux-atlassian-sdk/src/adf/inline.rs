//! Inline nodes that are not text: `mention`, `emoji`, `date`, `status` and the
//! smart-link cards.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::node::AdfExtraKeys;

/// A `mention`: a person named in the text, who Jira notifies.
///
/// ```
/// use threatflux_atlassian_sdk::adf::{AdfBlock, AdfDocument, AdfInline, AdfMention};
///
/// let doc = AdfDocument::new([AdfBlock::paragraph([
///     AdfMention::new("5b10ac8d82e05b22cc7d4ef5").with_text("@Mia").into(),
///     AdfInline::text(" please review"),
/// ])]);
/// doc.validate()?;
/// # Ok::<(), threatflux_atlassian_sdk::adf::AdfValidationError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfMention {
    /// Carries the required account id.
    pub attrs: AdfMentionAttrs,
    /// Keys this crate does not model, such as `marks`, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfMention {
    /// Mentions the person whose Atlassian account id is `account_id`.
    ///
    /// The account id is the only thing Jira looks at. A user name or an email
    /// address here notifies nobody.
    pub fn new(account_id: impl Into<String>) -> Self {
        Self {
            attrs: AdfMentionAttrs {
                id: account_id.into(),
                text: None,
                other: AdfExtraKeys::new(),
            },
            other: AdfExtraKeys::new(),
        }
    }

    /// Sets the text shown where the account cannot be looked up, such as
    /// `@Mia`.
    #[must_use]
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.attrs.text = Some(text.into());
        self
    }
}

/// `attrs` of a `mention`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfMentionAttrs {
    /// Atlassian account id of the person.
    pub id: String,
    /// Text shown where the account cannot be looked up. Starts with `@` by
    /// convention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Attributes this crate does not model, such as `localId`, `accessLevel`
    /// and `userType`, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

/// An `emoji`, named rather than typed as a character.
///
/// The name is what makes a site's own custom emoji work. A standard emoji can
/// just as well be a character in a `text` node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfEmoji {
    /// Carries the required short name.
    pub attrs: AdfEmojiAttrs,
    /// Keys this crate does not model, such as `marks`, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfEmoji {
    /// The emoji called `short_name`, colons included: `:tada:`.
    pub fn new(short_name: impl Into<String>) -> Self {
        Self {
            attrs: AdfEmojiAttrs {
                short_name: short_name.into(),
                id: None,
                text: None,
                other: AdfExtraKeys::new(),
            },
            other: AdfExtraKeys::new(),
        }
    }

    /// Sets the emoji's id, which picks between emoji that share a name.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.attrs.id = Some(id.into());
        self
    }

    /// Sets the characters shown where the emoji cannot be drawn.
    #[must_use]
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.attrs.text = Some(text.into());
        self
    }
}

/// `attrs` of an `emoji`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdfEmojiAttrs {
    /// Name of the emoji, colons included.
    pub short_name: String,
    /// Id of the emoji, such as `1f389`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Characters shown where the emoji cannot be drawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Attributes this crate does not model, such as `localId`, kept verbatim.
    /// See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

/// A `date`, which Jira shows in each reader's own format.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfDate {
    /// Carries the required timestamp.
    pub attrs: AdfDateAttrs,
    /// Keys this crate does not model, such as `marks`, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfDate {
    /// The day containing `millis`, counted in milliseconds since the Unix
    /// epoch.
    ///
    /// Jira shows the day and not the time, so midnight UTC of the day you mean
    /// is the safe value.
    pub fn from_millis(millis: i64) -> Self {
        Self {
            attrs: AdfDateAttrs {
                timestamp: millis.to_string(),
                other: AdfExtraKeys::new(),
            },
            other: AdfExtraKeys::new(),
        }
    }
}

/// `attrs` of a `date`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfDateAttrs {
    /// Milliseconds since the Unix epoch, **as a string**. ADF does not accept a
    /// JSON number here.
    pub timestamp: String,
    /// Attributes this crate does not model, such as `localId`, kept verbatim.
    /// See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

/// A `status`: a short coloured label, such as `IN PROGRESS`.
///
/// Only a label. It has no connection to the status of an issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfStatus {
    /// Carries the required text and colour.
    pub attrs: AdfStatusAttrs,
    /// Keys this crate does not model, such as `marks`, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfStatus {
    /// A label reading `text`, in `color`.
    pub fn new(text: impl Into<String>, color: AdfStatusColor) -> Self {
        Self {
            attrs: AdfStatusAttrs {
                text: text.into(),
                color,
                other: AdfExtraKeys::new(),
            },
            other: AdfExtraKeys::new(),
        }
    }
}

/// `attrs` of a `status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfStatusAttrs {
    /// What the label says.
    pub text: String,
    /// Colour of the label.
    pub color: AdfStatusColor,
    /// Attributes this crate does not model, such as `localId` and `style`, kept
    /// verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

/// Colour of a `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum AdfStatusColor {
    /// `neutral` -- grey.
    Neutral,
    /// `purple`.
    Purple,
    /// `blue`.
    Blue,
    /// `red`.
    Red,
    /// `yellow`.
    Yellow,
    /// `green`.
    Green,
    /// Any other colour, as `#rrggbb`.
    ///
    /// A read puts every string that is not one of the names above here, so that
    /// it survives. [`AdfDocument::validate`](super::AdfDocument::validate)
    /// accepts `#rrggbb` only.
    #[serde(untagged)]
    Hex(String),
}

/// An `inlineCard`: a link in running text, shown with the title and icon of
/// what it points at.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfInlineCard {
    /// Says what the card points at.
    pub attrs: AdfCardAttrs,
    /// Keys this crate does not model, such as `marks`, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfInlineCard {
    /// A card for `url`.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            attrs: AdfCardAttrs::new(url),
            other: AdfExtraKeys::new(),
        }
    }
}

/// A `blockCard`: a link shown as a box of its own, with a short preview.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfBlockCard {
    /// Says what the card points at.
    pub attrs: AdfCardAttrs,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfBlockCard {
    /// A card for `url`.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            attrs: AdfCardAttrs::new(url),
            other: AdfExtraKeys::new(),
        }
    }
}

/// `attrs` of an `inlineCard` or a `blockCard`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfCardAttrs {
    /// Address of the thing the card shows.
    ///
    /// Absent on a card that came from Jira with `data` or, for a `blockCard`,
    /// `datasource` in its place. Those two hold free-form JSON, so they stay in
    /// [`other`](Self::other): such a card can be read and written back, and has
    /// no constructor here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Attributes this crate does not model, such as `localId`, `data` and
    /// `datasource`, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfCardAttrs {
    /// Attributes pointing the card at `url`.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: Some(url.into()),
            other: AdfExtraKeys::new(),
        }
    }
}
