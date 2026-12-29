//! Marks that carry attributes: `textColor`, `backgroundColor` and `subsup`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::node::AdfExtraKeys;

/// The body of a `textColor` or a `backgroundColor` mark.
///
/// Build one with [`AdfMark::text_color`](super::AdfMark::text_color) or
/// [`AdfMark::background_color`](super::AdfMark::background_color).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfColorMark {
    /// Carries the required colour.
    pub attrs: AdfColorMarkAttrs,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfColorMark {
    /// The colour `color`, as `#rrggbb`.
    pub fn new(color: impl Into<String>) -> Self {
        Self {
            attrs: AdfColorMarkAttrs {
                color: color.into(),
                other: AdfExtraKeys::new(),
            },
            other: AdfExtraKeys::new(),
        }
    }
}

/// `attrs` of a `textColor` or a `backgroundColor` mark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfColorMarkAttrs {
    /// The colour, as `#rrggbb`. ADF accepts no other notation here.
    pub color: String,
    /// Attributes this crate does not model, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

/// The body of a `subsup` mark: text set below or above the line.
///
/// Build one with [`AdfMark::subscript`](super::AdfMark::subscript) or
/// [`AdfMark::superscript`](super::AdfMark::superscript).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfSubsup {
    /// Says which of the two it is.
    pub attrs: AdfSubsupAttrs,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfSubsup {
    /// A mark setting text according to `position`.
    pub const fn new(position: AdfSubsupType) -> Self {
        Self {
            attrs: AdfSubsupAttrs {
                position,
                other: AdfExtraKeys::new(),
            },
            other: AdfExtraKeys::new(),
        }
    }
}

/// `attrs` of a `subsup` mark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfSubsupAttrs {
    /// Below or above the line. ADF calls this attribute `type`.
    #[serde(rename = "type")]
    pub position: AdfSubsupType,
    /// Attributes this crate does not model, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

/// Whether a `subsup` mark is a subscript or a superscript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum AdfSubsupType {
    /// `sub` -- below the line, as in H₂O.
    #[serde(rename = "sub")]
    Subscript,
    /// `sup` -- above the line, as in x².
    #[serde(rename = "sup")]
    Superscript,
}
