//! `taskList` and `decisionList`, and the items inside them.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::lossless::lossless;
use super::node::{AdfExtraKeys, AdfInline};

/// `attrs` of a `taskList` or a `decisionList`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdfLocalIdAttrs {
    /// Name for this node, unique within the document.
    ///
    /// ADF requires one on these lists and their items, because Jira uses it to
    /// find the item whose box a reader ticked. Any string works. A UUID is what
    /// Atlassian's own editor uses.
    pub local_id: String,
    /// Attributes this crate does not model, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfLocalIdAttrs {
    /// Attributes naming the node `local_id`.
    pub fn new(local_id: impl Into<String>) -> Self {
        Self {
            local_id: local_id.into(),
            other: AdfExtraKeys::new(),
        }
    }
}

/// A `taskList`: a checklist.
///
/// ```
/// use threatflux_atlassian_sdk::adf::{AdfDocument, AdfTaskItem, AdfTaskList, AdfTaskState};
///
/// let list = AdfTaskList::new(
///     "release",
///     [
///         AdfTaskItem::text("release-1", "bump openssl").with_state(AdfTaskState::Done),
///         AdfTaskItem::text("release-2", "cut the release"),
///     ],
/// );
/// AdfDocument::new([list.into()]).validate()?;
/// # Ok::<(), threatflux_atlassian_sdk::adf::AdfValidationError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfTaskList {
    /// Carries the required `localId`.
    pub attrs: AdfLocalIdAttrs,
    /// Items and indented sub-lists. ADF requires at least one.
    pub content: Vec<AdfTaskNode>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfTaskList {
    /// A checklist named `local_id` holding `content`.
    ///
    /// Takes [`AdfTaskItem`]s directly. To mix in an indented sub-list, convert
    /// each entry with `.into()`.
    pub fn new<I, N>(local_id: impl Into<String>, content: I) -> Self
    where
        I: IntoIterator<Item = N>,
        N: Into<AdfTaskNode>,
    {
        Self {
            attrs: AdfLocalIdAttrs::new(local_id),
            content: content.into_iter().map(Into::into).collect(),
            other: AdfExtraKeys::new(),
        }
    }
}

/// A child of a `taskList`.
///
/// ADF indents a checklist by putting a `taskList` beside the items of its
/// parent list, not inside one of them, which is why this is an enum.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "camelCase")]
#[non_exhaustive]
pub enum AdfTaskNode {
    /// `taskItem` -- one line with a box to tick.
    #[serde(deserialize_with = "lossless")]
    TaskItem(AdfTaskItem),
    /// `taskList` -- an indented sub-list.
    #[serde(deserialize_with = "lossless")]
    TaskList(AdfTaskList),
    /// A child this crate does not model (`blockTaskItem`, ...), preserved
    /// verbatim.
    ///
    /// Rejected by [`AdfDocument::validate`](super::AdfDocument::validate),
    /// exactly like [`AdfBlock::Unknown`](super::AdfBlock::Unknown).
    #[serde(untagged)]
    Unknown(Value),
}

impl From<AdfTaskItem> for AdfTaskNode {
    fn from(item: AdfTaskItem) -> Self {
        Self::TaskItem(item)
    }
}

impl From<AdfTaskList> for AdfTaskNode {
    fn from(list: AdfTaskList) -> Self {
        Self::TaskList(list)
    }
}

/// A `taskItem`: one line of a checklist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfTaskItem {
    /// Carries the required `localId` and `state`.
    pub attrs: AdfTaskItemAttrs,
    /// Inline children, in document order. An item holds no blocks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content: Vec<AdfInline>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfTaskItem {
    /// An unticked item named `local_id` holding `content`.
    pub fn new(local_id: impl Into<String>, content: impl IntoIterator<Item = AdfInline>) -> Self {
        Self {
            attrs: AdfTaskItemAttrs {
                local_id: local_id.into(),
                state: AdfTaskState::Todo,
                other: AdfExtraKeys::new(),
            },
            content: content.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }

    /// An unticked item named `local_id` holding one run of `text`.
    pub fn text(local_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self::new(local_id, [AdfInline::text(text)])
    }

    /// Sets whether the box is ticked.
    #[must_use]
    pub const fn with_state(mut self, state: AdfTaskState) -> Self {
        self.attrs.state = state;
        self
    }
}

/// `attrs` of a `taskItem`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdfTaskItemAttrs {
    /// Name for this item, unique within the document. See
    /// [`AdfLocalIdAttrs::local_id`].
    pub local_id: String,
    /// Whether the box is ticked.
    pub state: AdfTaskState,
    /// Attributes this crate does not model, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

/// Whether a `taskItem` is ticked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum AdfTaskState {
    /// `TODO` -- not ticked.
    #[default]
    Todo,
    /// `DONE` -- ticked.
    Done,
}

/// A `decisionList`: decisions that were taken, each marked as such.
///
/// ```
/// use threatflux_atlassian_sdk::adf::{AdfDecisionItem, AdfDecisionList, AdfDocument};
///
/// let list = AdfDecisionList::new("d", [AdfDecisionItem::text("d-1", "pin to 3.0.16")]);
/// AdfDocument::new([list.into()]).validate()?;
/// # Ok::<(), threatflux_atlassian_sdk::adf::AdfValidationError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfDecisionList {
    /// Carries the required `localId`.
    pub attrs: AdfLocalIdAttrs,
    /// Decisions. ADF requires at least one.
    pub content: Vec<AdfDecisionItem>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfDecisionList {
    /// A list of decisions named `local_id` holding `items`.
    pub fn new(
        local_id: impl Into<String>,
        items: impl IntoIterator<Item = AdfDecisionItem>,
    ) -> Self {
        Self {
            attrs: AdfLocalIdAttrs::new(local_id),
            content: items.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }
}

/// The `type` discriminator of a decision item.
///
/// Exists for the same reason as [`AdfListItemType`](super::AdfListItemType).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum AdfDecisionItemType {
    /// The literal `decisionItem`.
    #[default]
    #[serde(rename = "decisionItem")]
    DecisionItem,
}

/// A `decisionItem`: the only legal child of a `decisionList`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfDecisionItem {
    /// Always [`AdfDecisionItemType::DecisionItem`]. Serializes as
    /// `"type": "decisionItem"`.
    #[serde(rename = "type")]
    pub node_type: AdfDecisionItemType,
    /// Carries the required `localId` and `state`.
    pub attrs: AdfDecisionItemAttrs,
    /// Inline children, in document order. An item holds no blocks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content: Vec<AdfInline>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfDecisionItem {
    /// A decision named `local_id` holding `content`, in the state `DECIDED`.
    pub fn new(local_id: impl Into<String>, content: impl IntoIterator<Item = AdfInline>) -> Self {
        Self {
            node_type: AdfDecisionItemType::DecisionItem,
            attrs: AdfDecisionItemAttrs {
                local_id: local_id.into(),
                state: AdfDecisionItemAttrs::DECIDED.to_string(),
                other: AdfExtraKeys::new(),
            },
            content: content.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }

    /// A decision named `local_id` holding one run of `text`.
    pub fn text(local_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self::new(local_id, [AdfInline::text(text)])
    }

    /// Sets the state.
    #[must_use]
    pub fn with_state(mut self, state: impl Into<String>) -> Self {
        self.attrs.state = state.into();
        self
    }
}

/// `attrs` of a `decisionItem`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdfDecisionItemAttrs {
    /// Name for this item, unique within the document. See
    /// [`AdfLocalIdAttrs::local_id`].
    pub local_id: String,
    /// State of the decision, normally [`DECIDED`](Self::DECIDED).
    ///
    /// A string rather than an enum: Atlassian's schema does not list the
    /// values.
    pub state: String,
    /// Attributes this crate does not model, kept verbatim. See
    /// [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfDecisionItemAttrs {
    /// The state Atlassian's own editor writes.
    pub const DECIDED: &'static str = "DECIDED";
}
