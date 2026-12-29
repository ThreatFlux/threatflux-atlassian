//! `panel`, `expand` and `nestedExpand`: boxes that hold other blocks.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::node::{AdfBlock, AdfExtraKeys};

/// A `panel`: a coloured box that sets some blocks apart.
///
/// ```
/// use threatflux_atlassian_sdk::adf::{AdfBlock, AdfDocument, AdfPanel, AdfPanelType};
///
/// let panel = AdfPanel::new(
///     AdfPanelType::Warning,
///     [AdfBlock::paragraph_text("Patch before Friday.")],
/// );
/// AdfDocument::new([panel.into()]).validate()?;
/// # Ok::<(), threatflux_atlassian_sdk::adf::AdfValidationError>(())
/// ```
///
/// ADF does not allow a table, a quotation, an expand or another panel inside
/// one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfPanel {
    /// Carries the required `panelType`.
    pub attrs: AdfPanelAttrs,
    /// Block children. ADF requires at least one.
    pub content: Vec<AdfBlock>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfPanel {
    /// A panel of type `panel_type` holding `content`.
    pub fn new(panel_type: AdfPanelType, content: impl IntoIterator<Item = AdfBlock>) -> Self {
        Self {
            attrs: AdfPanelAttrs::new(panel_type),
            content: content.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }

    /// Sets the icon by its emoji short name, such as `:rotating_light:`.
    ///
    /// Jira shows it on a [`Custom`](AdfPanelType::Custom) panel only; the other
    /// types have an icon of their own. The same goes for
    /// [`with_icon_id`](Self::with_icon_id),
    /// [`with_icon_text`](Self::with_icon_text) and
    /// [`with_color`](Self::with_color).
    #[must_use]
    pub fn with_icon(mut self, short_name: impl Into<String>) -> Self {
        self.attrs.panel_icon = Some(short_name.into());
        self
    }

    /// Sets the icon's emoji id, such as `1f6a8`.
    #[must_use]
    pub fn with_icon_id(mut self, id: impl Into<String>) -> Self {
        self.attrs.panel_icon_id = Some(id.into());
        self
    }

    /// Sets the characters shown where the icon cannot be drawn.
    #[must_use]
    pub fn with_icon_text(mut self, text: impl Into<String>) -> Self {
        self.attrs.panel_icon_text = Some(text.into());
        self
    }

    /// Sets the panel's colour, such as `#deebff`.
    #[must_use]
    pub fn with_color(mut self, color: impl Into<String>) -> Self {
        self.attrs.panel_color = Some(color.into());
        self
    }
}

/// `attrs` of a `panel`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdfPanelAttrs {
    /// Which kind of panel this is.
    pub panel_type: AdfPanelType,
    /// Icon of a custom panel, as an emoji short name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_icon: Option<String>,
    /// Icon of a custom panel, as an emoji id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_icon_id: Option<String>,
    /// Characters shown where the icon cannot be drawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_icon_text: Option<String>,
    /// Colour of a custom panel.
    ///
    /// Atlassian's schema accepts any string here, so the format is not checked.
    /// `#rrggbb` always works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_color: Option<String>,
    /// Attributes this crate does not model, such as `localId`, kept verbatim.
    /// See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfPanelAttrs {
    /// Attributes of a plain panel of type `panel_type`.
    pub const fn new(panel_type: AdfPanelType) -> Self {
        Self {
            panel_type,
            panel_icon: None,
            panel_icon_id: None,
            panel_icon_text: None,
            panel_color: None,
            other: AdfExtraKeys::new(),
        }
    }
}

/// Which kind of `panel` it is. Sets the colour and the icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum AdfPanelType {
    /// `info` -- blue.
    Info,
    /// `note` -- purple.
    Note,
    /// `tip` -- green, an older spelling of [`Success`](Self::Success).
    Tip,
    /// `success` -- green.
    Success,
    /// `warning` -- yellow.
    Warning,
    /// `error` -- red.
    Error,
    /// `custom` -- the colour and icon given in [`AdfPanelAttrs`].
    Custom,
}

/// An `expand`: a titled section the reader opens and closes.
///
/// ADF allows one at the top of a document only. Inside a table cell or another
/// expand the same thing is a different node, [`AdfNestedExpand`].
///
/// ```
/// use threatflux_atlassian_sdk::adf::{AdfBlock, AdfDocument, AdfExpand};
///
/// let expand = AdfExpand::new([AdfBlock::code_block("...")]).with_title("Full log");
/// AdfDocument::new([expand.into()]).validate()?;
/// # Ok::<(), threatflux_atlassian_sdk::adf::AdfValidationError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfExpand {
    /// Carries the optional `title`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<AdfExpandAttrs>,
    /// Block children. ADF requires at least one.
    pub content: Vec<AdfBlock>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfExpand {
    /// An untitled expand holding `content`.
    pub fn new(content: impl IntoIterator<Item = AdfBlock>) -> Self {
        Self {
            attrs: None,
            content: content.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }

    /// Sets the line shown while the section is closed.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.attrs.get_or_insert_default().title = Some(title.into());
        self
    }
}

/// A `nestedExpand`: an [`AdfExpand`] inside a table cell or another expand.
///
/// A separate type because ADF gives it a separate node type, a shorter list of
/// allowed children, and `attrs` it always has to carry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfNestedExpand {
    /// Carries the optional `title`. The object itself is required, so an
    /// untitled one is written as `"attrs": {}`.
    pub attrs: AdfExpandAttrs,
    /// Block children. ADF requires at least one.
    pub content: Vec<AdfBlock>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfNestedExpand {
    /// An untitled nested expand holding `content`.
    pub fn new(content: impl IntoIterator<Item = AdfBlock>) -> Self {
        Self {
            attrs: AdfExpandAttrs::default(),
            content: content.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }

    /// Sets the line shown while the section is closed.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.attrs.title = Some(title.into());
        self
    }
}

/// `attrs` of an `expand` or a `nestedExpand`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfExpandAttrs {
    /// The line shown while the section is closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Attributes this crate does not model, such as `localId`, kept verbatim.
    /// See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}
