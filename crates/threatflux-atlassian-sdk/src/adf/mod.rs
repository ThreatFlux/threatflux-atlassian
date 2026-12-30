//! Typed Atlassian Document Format (ADF).
//!
//! Jira Cloud's v3 API carries every rich-text field -- issue descriptions,
//! comment bodies -- as ADF rather than as a string. ADF is deeply nested,
//! internally tagged JSON: every node is an object with a `type`, and depending
//! on that type an optional `content` array, an `attrs` object, and a `marks`
//! array.
//!
//! ```json
//! {
//!   "type": "doc",
//!   "version": 1,
//!   "content": [
//!     {
//!       "type": "paragraph",
//!       "content": [
//!         {"type": "text", "text": "see "},
//!         {"type": "text", "text": "the advisory",
//!          "marks": [{"type": "link", "attrs": {"href": "https://example.test/a"}}]}
//!       ]
//!     }
//!   ]
//! }
//! ```
//!
//! # The model
//!
//! [`AdfDocument`] is the root. Its children are [`AdfBlock`]s; a block's inline
//! children are [`AdfInline`]s; a list's children are [`AdfListItem`]s; a text
//! run's formatting is a list of [`AdfMark`]s. Splitting the enums by ADF's own
//! block/inline content categories -- rather than modelling one flat `Node` type
//! -- is what makes an invalid tree unrepresentable: a `hardBreak` cannot appear
//! at document top level and a `paragraph` cannot appear inside a `paragraph`,
//! because neither type-checks.
//!
//! Construct documents with the node constructors or with
//! [`AdfDocumentBuilder`]:
//!
//! ```
//! use threatflux_atlassian_sdk::adf::{AdfBlock, AdfDocument, AdfInline};
//! use serde_json::json;
//!
//! let doc = AdfDocument::new([AdfBlock::paragraph([
//!     AdfInline::text("first line"),
//!     AdfInline::hard_break(),
//!     AdfInline::text("second line"),
//! ])]);
//!
//! doc.validate()?;
//! assert_eq!(
//!     serde_json::to_value(&doc)?,
//!     json!({
//!         "type": "doc",
//!         "version": 1,
//!         "content": [{
//!             "type": "paragraph",
//!             "content": [
//!                 {"type": "text", "text": "first line"},
//!                 {"type": "hardBreak"},
//!                 {"type": "text", "text": "second line"}
//!             ]
//!         }]
//!     })
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # What can be written
//!
//! | Kind | Nodes |
//! |---|---|
//! | Text blocks | `paragraph`, `heading`, `codeBlock`, `blockquote`, `rule`, `bulletList`, `orderedList` |
//! | Tables | [`table`](AdfTable), [`tableRow`](AdfTableRow), [`tableCell` and `tableHeader`](AdfTableCell) |
//! | Boxes | [`panel`](AdfPanel), [`expand`](AdfExpand), [`nestedExpand`](AdfNestedExpand) |
//! | Tasks and decisions | [`taskList`](AdfTaskList), [`taskItem`](AdfTaskItem), [`decisionList`](AdfDecisionList), [`decisionItem`](AdfDecisionItem) |
//! | Pictures and files | [`mediaSingle`](AdfMediaSingle), [`mediaGroup`](AdfMediaGroup), [`media`](AdfMedia), [`caption`](AdfCaption) |
//! | Inline | `text`, `hardBreak`, [`mention`](AdfMention), [`emoji`](AdfEmoji), [`date`](AdfDate), [`status`](AdfStatus) |
//! | Link cards | [`inlineCard`](AdfInlineCard), [`blockCard`](AdfBlockCard) |
//! | Marks | `link`, `strong`, `em`, `code`, `strike`, `underline`, [`textColor` and `backgroundColor`](AdfColorMark), [`subsup`](AdfSubsup) |
//!
//! A comment that names somebody and shows them a table:
//!
//! ```
//! use threatflux_atlassian_sdk::adf::{
//!     AdfBlock, AdfDocument, AdfInline, AdfMention, AdfTable, AdfTableRow,
//! };
//!
//! let doc = AdfDocument::new([
//!     AdfBlock::paragraph([
//!         AdfMention::new("5b10ac8d82e05b22cc7d4ef5").with_text("@Mia").into(),
//!         AdfInline::text(" two packages are still open"),
//!     ]),
//!     AdfTable::new([
//!         AdfTableRow::header_text(["Package", "Fixed in"]),
//!         AdfTableRow::text(["openssl", "3.0.16"]),
//!     ])
//!     .into(),
//! ]);
//! doc.validate()?;
//! # Ok::<(), threatflux_atlassian_sdk::adf::AdfValidationError>(())
//! ```
//!
//! ADF is particular about nesting -- a panel cannot hold a table, a list item
//! cannot hold a heading -- and the types above do not rule every wrong
//! combination out. [`AdfDocument::validate`] does, and lists the rules.
//!
//! # Unmodelled nodes survive a round trip
//!
//! Human-edited Jira descriptions contain more than that: `extension`,
//! `embedCard`, `layoutSection`, `placeholder`, and whatever Atlassian ships
//! next. A closed enum would fail those reads outright (`unknown variant`), and a
//! `#[serde(other)]`-style catch-all would parse them and then re-serialize them
//! as something else, quietly destroying a macro on the first read-modify-write.
//!
//! So each enum ends in an `Unknown` variant holding the raw
//! [`serde_json::Value`], reached through an untagged fallback that serde tries
//! only after every modelled variant has failed. An unmodelled node is preserved
//! byte-for-byte and re-emitted exactly as it arrived:
//!
//! ```
//! use threatflux_atlassian_sdk::adf::AdfDocument;
//!
//! let raw = r#"{"type":"doc","version":1,"content":[
//!     {"type":"paragraph","content":[{"type":"text","text":"before"}]},
//!     {"type":"extension","attrs":{"extensionType":"com.example.macro",
//!                                  "extensionKey":"chart","parameters":{"rows":3}}}
//! ]}"#;
//!
//! let original: serde_json::Value = serde_json::from_str(raw)?;
//! let parsed: AdfDocument = serde_json::from_value(original.clone())?;
//! assert_eq!(serde_json::to_value(&parsed)?, original);
//! # Ok::<(), serde_json::Error>(())
//! ```
//!
//! The same fallback also catches a *malformed* known node -- a `heading` whose
//! `attrs` carry no `level` degrades to `Unknown` instead of failing the parse.
//! That is the deliberate cost of read tolerance, and it is why
//! [`AdfDocument::validate`] rejects `Unknown` on every write path: a document
//! that came in damaged must not go back out as a request body.
//!
//! # A typed read never costs anything
//!
//! A `table` or a `mention` used to be an `Unknown` node, kept as raw JSON and
//! therefore exact to the last key. Being typed must not make it worse than that,
//! and it could: a table holds paragraphs, and the normalizations [listed
//! below](self#what-is-and-is-not-preserved-exactly) would then apply inside it.
//!
//! So every node that is backed by a struct of its own is written back in memory
//! as it is read and compared with what arrived. If a single key would be lost,
//! the node becomes `Unknown` after all: preserved exactly, and refused on a
//! write, the way it was before it had a type. In practice this happens to a
//! table with an explicit `null` attribute or an explicit empty `content` array
//! somewhere inside it.
//!
//! # Unmodelled keys survive too
//!
//! An `Unknown` variant makes a whole unmodelled *node type* lossless. It does
//! nothing for an unmodelled *key* on a node type this crate does model, and
//! that is the case a read-modify-write actually hits: parse an issue's
//! description, change one paragraph, write it back, and any attribute this
//! crate has no field for would be gone -- silently, because
//! [`AdfDocument::validate`], the gate that keeps read tolerances out of request
//! bodies, sees a perfectly ordinary paragraph and passes it.
//!
//! So every modelled node ADF gives attributes to also carries an
//! [`AdfExtraKeys`] map, flattened into the node, holding whatever this crate
//! had no field for. Those keys go back out exactly as they came in:
//!
//! ```
//! use threatflux_atlassian_sdk::adf::AdfDocument;
//!
//! // `localId` on the paragraph and `occurrenceKey` on the link mark are keys
//! // this crate does not model, on nodes it does.
//! let raw = r#"{"type":"doc","version":1,"content":[
//!     {"type":"paragraph","attrs":{"localId":"p-1"},"content":[
//!         {"type":"text","text":"advisory","marks":[
//!             {"type":"link","attrs":{"href":"https://example.test/a",
//!                                     "occurrenceKey":"k-1"}}
//!         ]}
//!     ]}
//! ]}"#;
//!
//! let original: serde_json::Value = serde_json::from_str(raw)?;
//! let parsed: AdfDocument = serde_json::from_value(original.clone())?;
//! assert_eq!(serde_json::to_value(&parsed)?, original);
//! # Ok::<(), serde_json::Error>(())
//! ```
//!
//! The exceptions are the nodes ADF defines with no attributes at all --
//! [`Rule`](AdfBlock::Rule), [`HardBreak`](AdfInline::HardBreak) and the five
//! formatting marks [`Strong`](AdfMark::Strong), [`Em`](AdfMark::Em),
//! [`Code`](AdfMark::Code), [`Strike`](AdfMark::Strike) and
//! [`Underline`](AdfMark::Underline). They stay unit variants, so a key that
//! turns up on one of them is dropped. Nothing in the published schema can put
//! one there, and making them struct variants would cost every caller of
//! `AdfMark::Strong` a field it can never use.
//!
//! Writes stay strict about the map: [`AdfDocument::validate`] refuses one
//! holding a key its own node writes, which a parse can never produce and a
//! hand-assembled document could use to overwrite a node's `type`.
//!
//! # What is and is not preserved exactly
//!
//! `to_value(from_value(x)) == x` holds for every document in the shape Jira
//! emits. Three normalizations apply to shapes Jira does not emit, all of them
//! semantics-preserving, and none of them inside a node that is [compared as it
//! is read](self#a-typed-read-never-costs-anything):
//!
//! | Input | Re-emitted as | Why |
//! |---|---|---|
//! | `{"type":"paragraph","content":[]}` | `{"type":"paragraph"}` | An absent `content` and an empty one mean the same empty paragraph; the bare form is Jira's own. |
//! | `{"type":"text","text":"a","marks":[]}` | `{"type":"text","text":"a"}` | Same, for an unmarked run. |
//! | `{"type":"hardBreak","attrs":{"text":"\n"}}` | `{"type":"hardBreak"}` | [`AdfInline::HardBreak`] is a unit variant; the schema fixes those `attrs` to that one literal, so nothing is lost but the keystrokes. |
//!
//! # Reads are tolerant, writes are strict
//!
//! Deserialization accepts whatever Atlassian sends. [`AdfDocument::validate`]
//! is the gate that keeps those tolerances out of request bodies, and it is
//! applied on every v3 write. Its exact contract -- including what it
//! deliberately does not check -- is on the method.
//!
//! # Not provided
//!
//! Marks on a `media` (a link or a border), the `data` and `datasource` forms of
//! a card, and `blockTaskItem` can be read but not built. The first two are kept
//! as [unmodelled keys](AdfExtraKeys), so a document that has them can still be
//! written back; the last is an [`Unknown`](AdfTaskNode::Unknown) node.
//!
//! There is no ADF-to-plain-text conversion. Providing one would re-create the
//! plain-text fallback that typed ADF exists to eliminate: a caller reaching for
//! it on a write path would silently flatten every table, link and code block in
//! the document.

mod builder;
mod container;
mod inline;
mod lossless;
mod mark;
mod media;
mod nesting;
mod node;
mod rich_text;
mod rules;
#[cfg(test)]
mod struct_node_tests;
mod table;
mod task;
mod text;
mod validate;

pub use builder::AdfDocumentBuilder;
pub use container::{
    AdfExpand, AdfExpandAttrs, AdfNestedExpand, AdfPanel, AdfPanelAttrs, AdfPanelType,
};
pub use inline::{
    AdfBlockCard, AdfCardAttrs, AdfDate, AdfDateAttrs, AdfEmoji, AdfEmojiAttrs, AdfInlineCard,
    AdfMention, AdfMentionAttrs, AdfStatus, AdfStatusAttrs, AdfStatusColor,
};
pub use mark::{AdfColorMark, AdfColorMarkAttrs, AdfSubsup, AdfSubsupAttrs, AdfSubsupType};
pub use media::{
    AdfCaption, AdfCaptionType, AdfMedia, AdfMediaAttrs, AdfMediaGroup, AdfMediaLayout,
    AdfMediaNodeType, AdfMediaSingle, AdfMediaSingleAttrs, AdfMediaSingleChild, AdfMediaType,
    AdfMediaWidthType,
};
pub use node::{
    AdfBlock, AdfCodeBlockAttrs, AdfDocType, AdfDocument, AdfExtraKeys, AdfHeadingAttrs, AdfInline,
    AdfLinkAttrs, AdfListItem, AdfListItemType, AdfMark, AdfOrderedListAttrs, ADF_VERSION,
};
pub use rich_text::RichText;
pub use table::{
    AdfTable, AdfTableAttrs, AdfTableCell, AdfTableCellAttrs, AdfTableCellType,
    AdfTableDisplayMode, AdfTableLayout, AdfTableRow, AdfTableRowType,
};
pub use task::{
    AdfDecisionItem, AdfDecisionItemAttrs, AdfDecisionItemType, AdfDecisionList, AdfLocalIdAttrs,
    AdfTaskItem, AdfTaskItemAttrs, AdfTaskList, AdfTaskNode, AdfTaskState,
};
pub use text::{
    text_to_adf, text_to_adf_bounded, AdfLimits, DEFAULT_MAX_CHARS, DEFAULT_MAX_NODES,
    TRUNCATION_MARKER,
};
pub use validate::{AdfValidationError, MAX_NESTING_DEPTH};
