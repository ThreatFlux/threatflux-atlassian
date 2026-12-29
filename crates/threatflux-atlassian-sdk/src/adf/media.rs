//! `mediaSingle`, `mediaGroup` and the `media` inside them.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};

use super::node::{AdfExtraKeys, AdfInline};

/// A `mediaSingle`: one picture or file shown in the page, with an optional
/// caption.
///
/// ```
/// use threatflux_atlassian_sdk::adf::{
///     AdfDocument, AdfInline, AdfMedia, AdfMediaLayout, AdfMediaSingle,
/// };
///
/// let picture = AdfMediaSingle::new(
///     AdfMediaLayout::Center,
///     AdfMedia::external("https://example.test/graph.png").with_alt("Error rate"),
/// )
/// .with_width_percent(60)
/// .with_caption([AdfInline::text("Errors since the release")]);
///
/// AdfDocument::new([picture.into()]).validate()?;
/// # Ok::<(), threatflux_atlassian_sdk::adf::AdfValidationError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfMediaSingle {
    /// Where the picture sits and how wide it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<AdfMediaSingleAttrs>,
    /// The `media`, then an optional `caption`.
    pub content: Vec<AdfMediaSingleChild>,
    /// Keys this crate does not model, such as `marks`, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfMediaSingle {
    /// `media` placed on the page according to `layout`.
    pub fn new(layout: AdfMediaLayout, media: AdfMedia) -> Self {
        Self {
            attrs: Some(AdfMediaSingleAttrs::new(layout)),
            content: vec![AdfMediaSingleChild::Media(media)],
            other: AdfExtraKeys::new(),
        }
    }

    /// Adds a line of text under the picture.
    ///
    /// ADF allows one caption, so calling this twice fails validation.
    #[must_use]
    pub fn with_caption(mut self, content: impl IntoIterator<Item = AdfInline>) -> Self {
        self.content
            .push(AdfMediaSingleChild::Caption(AdfCaption::new(content)));
        self
    }

    /// Sets the width as a percentage of the page, 0 to 100.
    ///
    /// Has no effect on a value whose [`attrs`](Self::attrs) were removed, since
    /// a width without a layout is not legal.
    #[must_use]
    pub fn with_width_percent(self, width: impl Into<Number>) -> Self {
        self.with_width(width.into(), AdfMediaWidthType::Percentage)
    }

    /// Sets the width in pixels.
    ///
    /// Has no effect on a value whose [`attrs`](Self::attrs) were removed, since
    /// a width without a layout is not legal.
    #[must_use]
    pub fn with_width_pixels(self, width: impl Into<Number>) -> Self {
        self.with_width(width.into(), AdfMediaWidthType::Pixel)
    }

    const fn with_width(mut self, width: Number, width_type: AdfMediaWidthType) -> Self {
        if let Some(attrs) = &mut self.attrs {
            attrs.width = Some(width);
            attrs.width_type = Some(width_type);
        }
        self
    }
}

/// `attrs` of a `mediaSingle`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdfMediaSingleAttrs {
    /// Where the picture sits on the page.
    pub layout: AdfMediaLayout,
    /// Width, in the unit [`width_type`](Self::width_type) names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<Number>,
    /// Unit of [`width`](Self::width). Absent means a percentage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width_type: Option<AdfMediaWidthType>,
    /// Attributes this crate does not model, such as `localId`, kept verbatim.
    /// See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfMediaSingleAttrs {
    /// Attributes placing the picture according to `layout`, at its own width.
    pub const fn new(layout: AdfMediaLayout) -> Self {
        Self {
            layout,
            width: None,
            width_type: None,
            other: AdfExtraKeys::new(),
        }
    }
}

/// Where a `mediaSingle` sits on the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum AdfMediaLayout {
    /// `center` -- centred, on a line of its own.
    Center,
    /// `wide` -- a little wider than the text around it.
    Wide,
    /// `full-width` -- the whole page.
    FullWidth,
    /// `wrap-left` -- on the left, with text flowing past it.
    WrapLeft,
    /// `wrap-right` -- on the right, with text flowing past it.
    WrapRight,
    /// `align-start` -- at the start of the line.
    AlignStart,
    /// `align-end` -- at the end of the line.
    AlignEnd,
}

/// Unit of a `mediaSingle` width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum AdfMediaWidthType {
    /// `percentage` -- of the page, 0 to 100.
    Percentage,
    /// `pixel`.
    Pixel,
}

/// A child of a `mediaSingle`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
#[non_exhaustive]
pub enum AdfMediaSingleChild {
    /// `media` -- the picture or file. Always first.
    Media(AdfMedia),
    /// `caption` -- the text under it. Always second, when there is one.
    Caption(AdfCaption),
    /// A child this crate does not model, preserved verbatim.
    ///
    /// Rejected by [`AdfDocument::validate`](super::AdfDocument::validate),
    /// exactly like [`AdfBlock::Unknown`](super::AdfBlock::Unknown).
    Unknown(Value),
}

/// The `type` discriminator of a caption.
///
/// Exists for the same reason as [`AdfListItemType`](super::AdfListItemType).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum AdfCaptionType {
    /// The literal `caption`.
    #[default]
    #[serde(rename = "caption")]
    Caption,
}

/// A `caption`: a line of text under a picture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfCaption {
    /// Always [`AdfCaptionType::Caption`]. Serializes as `"type": "caption"`.
    #[serde(rename = "type")]
    pub node_type: AdfCaptionType,
    /// Inline children, in document order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content: Vec<AdfInline>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfCaption {
    /// A caption holding `content`.
    pub fn new(content: impl IntoIterator<Item = AdfInline>) -> Self {
        Self {
            node_type: AdfCaptionType::Caption,
            content: content.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }
}

/// A `mediaGroup`: a row of attachments shown as cards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfMediaGroup {
    /// Attachments. ADF requires at least one.
    pub content: Vec<AdfMedia>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfMediaGroup {
    /// A group holding `media`.
    pub fn new(media: impl IntoIterator<Item = AdfMedia>) -> Self {
        Self {
            content: media.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }
}

/// The `type` discriminator of a media node.
///
/// Exists for the same reason as [`AdfListItemType`](super::AdfListItemType).
/// Not to be confused with [`AdfMediaType`], which says where the picture is
/// stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum AdfMediaNodeType {
    /// The literal `media`.
    #[default]
    #[serde(rename = "media")]
    Media,
}

/// A `media`: one picture or file, by reference.
///
/// ADF never holds the bytes. A picture is either stored by Atlassian and named
/// by an id, or sits at a URL somewhere else.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfMedia {
    /// Always [`AdfMediaNodeType::Media`]. Serializes as `"type": "media"`.
    #[serde(rename = "type")]
    pub node_type: AdfMediaNodeType,
    /// Says where the picture is.
    pub attrs: AdfMediaAttrs,
    /// Keys this crate does not model, such as `marks`, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfMedia {
    /// A file stored by Atlassian's media service.
    ///
    /// `id` is the media service's id, which is **not** the id of a Jira
    /// attachment. `collection` may be the empty string, which is what Jira
    /// itself often uses.
    pub fn file(id: impl Into<String>, collection: impl Into<String>) -> Self {
        Self::stored(AdfMediaType::File, id.into(), collection.into())
    }

    /// A link stored by Atlassian's media service.
    ///
    /// Takes the same two values as [`file`](Self::file).
    pub fn link(id: impl Into<String>, collection: impl Into<String>) -> Self {
        Self::stored(AdfMediaType::Link, id.into(), collection.into())
    }

    /// A picture at a URL outside Atlassian's media service.
    pub fn external(url: impl Into<String>) -> Self {
        Self::of(AdfMediaAttrs {
            url: Some(url.into()),
            ..AdfMediaAttrs::new(AdfMediaType::External)
        })
    }

    /// Sets the text read out or shown in place of the picture.
    #[must_use]
    pub fn with_alt(mut self, alt: impl Into<String>) -> Self {
        self.attrs.alt = Some(alt.into());
        self
    }

    /// Sets the picture's own size, in pixels.
    ///
    /// Jira uses it to reserve room before the picture has loaded.
    #[must_use]
    pub fn with_size(mut self, width: impl Into<Number>, height: impl Into<Number>) -> Self {
        self.attrs.width = Some(width.into());
        self.attrs.height = Some(height.into());
        self
    }

    const fn of(attrs: AdfMediaAttrs) -> Self {
        Self {
            node_type: AdfMediaNodeType::Media,
            attrs,
            other: AdfExtraKeys::new(),
        }
    }

    fn stored(media_type: AdfMediaType, id: String, collection: String) -> Self {
        Self::of(AdfMediaAttrs {
            id: Some(id),
            collection: Some(collection),
            ..AdfMediaAttrs::new(media_type)
        })
    }
}

/// `attrs` of a `media`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfMediaAttrs {
    /// Where the picture is stored. Decides which of the fields below are
    /// required.
    #[serde(rename = "type")]
    pub media_type: AdfMediaType,
    /// Media service id. Required unless the media is
    /// [`External`](AdfMediaType::External), and not allowed when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Media service collection. Required and allowed exactly when
    /// [`id`](Self::id) is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    /// Address of an [`External`](AdfMediaType::External) picture, which is the
    /// only kind that has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Text read out or shown in place of the picture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
    /// The picture's own width, in pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<Number>,
    /// The picture's own height, in pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<Number>,
    /// Attributes this crate does not model, such as `localId` and
    /// `occurrenceKey`, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfMediaAttrs {
    /// Attributes naming only the kind of media.
    ///
    /// Not enough on its own: [`AdfMedia::file`], [`AdfMedia::link`] and
    /// [`AdfMedia::external`] also fill in the reference ADF requires.
    pub const fn new(media_type: AdfMediaType) -> Self {
        Self {
            media_type,
            id: None,
            collection: None,
            url: None,
            alt: None,
            width: None,
            height: None,
            other: AdfExtraKeys::new(),
        }
    }
}

/// Where a `media` is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum AdfMediaType {
    /// `file` -- a file in Atlassian's media service.
    File,
    /// `link` -- a link in Atlassian's media service.
    Link,
    /// `external` -- a URL anywhere else.
    External,
}
