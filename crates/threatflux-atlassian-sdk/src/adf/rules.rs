//! What [`AdfDocument::validate`](super::AdfDocument::validate) checks on each
//! struct-backed node, one function per node.

use serde_json::Number;

use super::container::{AdfExpand, AdfExpandAttrs, AdfNestedExpand, AdfPanel};
use super::inline::{
    AdfBlockCard, AdfCardAttrs, AdfDate, AdfEmoji, AdfInlineCard, AdfMention, AdfStatus,
    AdfStatusColor,
};
use super::mark::{AdfColorMark, AdfSubsup};
use super::media::{
    AdfCaption, AdfMedia, AdfMediaGroup, AdfMediaSingle, AdfMediaSingleAttrs, AdfMediaSingleChild,
    AdfMediaType, AdfMediaWidthType,
};
use super::nesting::{Container, EXPAND, NESTED_EXPAND, PANEL, TABLE_CELL, TABLE_HEADER};
use super::table::{AdfTable, AdfTableCell, AdfTableCellAttrs, AdfTableCellType, AdfTableRow};
use super::task::{AdfDecisionItem, AdfDecisionList, AdfTaskItem, AdfTaskList, AdfTaskNode};
use super::validate::{
    check_attrs_extra_keys, check_extra_keys, check_not_empty, validate_blocks, validate_inlines,
    AdfValidationError, PathStack, Segment, ATTRS_AND_CONTENT_OWN_KEYS, ATTRS_OWN_KEYS,
    CONTENT_OWN_KEYS, MAX_NESTING_DEPTH,
};

type Outcome = Result<(), AdfValidationError>;

/// The one colour notation ADF accepts on a mark or a custom `status`.
const HEX_COLOR: &str = "a colour written as #rrggbb";

/// Largest width a `mediaSingle` measured in percent may have.
const MAX_PERCENT: f64 = 100.0;

const TABLE_ATTRS_OWN_KEYS: &[&str] = &["isNumberColumnEnabled", "layout", "width", "displayMode"];
const CELL_ATTRS_OWN_KEYS: &[&str] = &["colspan", "rowspan", "colwidth", "background"];
const PANEL_ATTRS_OWN_KEYS: &[&str] = &[
    "panelType",
    "panelIcon",
    "panelIconId",
    "panelIconText",
    "panelColor",
];
const EXPAND_ATTRS_OWN_KEYS: &[&str] = &["title"];
const LOCAL_ID_ATTRS_OWN_KEYS: &[&str] = &["localId"];
const ITEM_ATTRS_OWN_KEYS: &[&str] = &["localId", "state"];
const MEDIA_SINGLE_ATTRS_OWN_KEYS: &[&str] = &["layout", "width", "widthType"];
const MEDIA_ATTRS_OWN_KEYS: &[&str] =
    &["type", "id", "collection", "url", "alt", "width", "height"];
const MENTION_ATTRS_OWN_KEYS: &[&str] = &["id", "text"];
const EMOJI_ATTRS_OWN_KEYS: &[&str] = &["shortName", "id", "text"];
const DATE_ATTRS_OWN_KEYS: &[&str] = &["timestamp"];
const STATUS_ATTRS_OWN_KEYS: &[&str] = &["text", "color"];
const CARD_ATTRS_OWN_KEYS: &[&str] = &["url"];
const COLOR_ATTRS_OWN_KEYS: &[&str] = &["color"];
const SUBSUP_ATTRS_OWN_KEYS: &[&str] = &["type"];

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// Runs `check` on each child, with the path pointing at it.
fn each<T>(
    children: &[T],
    path: &mut PathStack,
    mut check: impl FnMut(&T, &mut PathStack) -> Outcome,
) -> Outcome {
    for (index, child) in children.iter().enumerate() {
        path.push(Segment::Content(index));
        check(child, path)?;
        path.pop();
    }
    Ok(())
}

/// Refuses a required string that is absent or holds only whitespace.
fn required(
    value: Option<&str>,
    node: &'static str,
    attribute: &'static str,
    path: &PathStack,
) -> Outcome {
    match value {
        Some(value) if !value.trim().is_empty() => Ok(()),
        _ => Err(AdfValidationError::MissingAttribute {
            node,
            attribute,
            path: path.render(),
        }),
    }
}

fn invalid(
    node: &'static str,
    attribute: &'static str,
    expected: &'static str,
    path: &PathStack,
) -> AdfValidationError {
    AdfValidationError::InvalidAttribute {
        node,
        attribute,
        expected,
        path: path.render(),
    }
}

/// Refuses a negative size.
fn not_negative(
    value: Option<&Number>,
    node: &'static str,
    attribute: &'static str,
    path: &PathStack,
) -> Outcome {
    if value.is_some_and(|value| !in_range(value, f64::INFINITY)) {
        return Err(invalid(node, attribute, "zero or more", path));
    }
    Ok(())
}

/// Whether `value` lies between zero and `max`.
fn in_range(value: &Number, max: f64) -> bool {
    value
        .as_f64()
        .is_some_and(|value| (0.0..=max).contains(&value))
}

/// Whether `color` is `#` and six hexadecimal digits.
fn is_hex_color(color: &str) -> bool {
    color
        .strip_prefix('#')
        .is_some_and(|digits| digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
}

// ---------------------------------------------------------------------------
// Tables.
// ---------------------------------------------------------------------------

pub(super) fn table(table: &AdfTable, path: &mut PathStack, depth: usize) -> Outcome {
    check_extra_keys(&table.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    if let Some(attrs) = &table.attrs {
        check_attrs_extra_keys(&attrs.other, TABLE_ATTRS_OWN_KEYS, path)?;
        not_negative(attrs.width.as_ref(), "table", "width", path)?;
    }
    check_not_empty(&table.content, "table", path)?;
    each(&table.content, path, |row, path| {
        table_row(row, path, depth)
    })
}

fn table_row(row: &AdfTableRow, path: &mut PathStack, depth: usize) -> Outcome {
    check_extra_keys(&row.other, CONTENT_OWN_KEYS, path)?;
    each(&row.content, path, |cell, path| {
        table_cell(cell, path, depth)
    })
}

fn table_cell(cell: &AdfTableCell, path: &mut PathStack, depth: usize) -> Outcome {
    let container: &Container = match cell.node_type {
        AdfTableCellType::TableCell => &TABLE_CELL,
        AdfTableCellType::TableHeader => &TABLE_HEADER,
    };
    check_extra_keys(&cell.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    if let Some(attrs) = &cell.attrs {
        check_attrs_extra_keys(&attrs.other, CELL_ATTRS_OWN_KEYS, path)?;
        cell_attrs(attrs, container.name, path)?;
    }
    check_not_empty(&cell.content, container.name, path)?;
    // The row and the cell are levels of their own, as a `listItem` is.
    validate_blocks(&cell.content, container, path, depth + 3)
}

fn cell_attrs(attrs: &AdfTableCellAttrs, node: &'static str, path: &PathStack) -> Outcome {
    for (attribute, span) in [("colspan", attrs.colspan), ("rowspan", attrs.rowspan)] {
        if span == Some(0) {
            return Err(invalid(node, attribute, "one or more", path));
        }
    }
    attrs
        .colwidth
        .iter()
        .flatten()
        .try_for_each(|width| not_negative(Some(width), node, "colwidth", path))
}

// ---------------------------------------------------------------------------
// Panels and expands.
// ---------------------------------------------------------------------------

pub(super) fn panel(panel: &AdfPanel, path: &mut PathStack, depth: usize) -> Outcome {
    check_extra_keys(&panel.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    check_attrs_extra_keys(&panel.attrs.other, PANEL_ATTRS_OWN_KEYS, path)?;
    check_not_empty(&panel.content, PANEL.name, path)?;
    validate_blocks(&panel.content, &PANEL, path, depth + 1)
}

pub(super) fn expand(expand: &AdfExpand, path: &mut PathStack, depth: usize) -> Outcome {
    check_extra_keys(&expand.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    if let Some(attrs) = &expand.attrs {
        expand_attrs(attrs, path)?;
    }
    check_not_empty(&expand.content, EXPAND.name, path)?;
    validate_blocks(&expand.content, &EXPAND, path, depth + 1)
}

pub(super) fn nested_expand(
    expand: &AdfNestedExpand,
    path: &mut PathStack,
    depth: usize,
) -> Outcome {
    check_extra_keys(&expand.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    expand_attrs(&expand.attrs, path)?;
    check_not_empty(&expand.content, NESTED_EXPAND.name, path)?;
    validate_blocks(&expand.content, &NESTED_EXPAND, path, depth + 1)
}

fn expand_attrs(attrs: &AdfExpandAttrs, path: &mut PathStack) -> Outcome {
    check_attrs_extra_keys(&attrs.other, EXPAND_ATTRS_OWN_KEYS, path)
}

// ---------------------------------------------------------------------------
// Tasks and decisions.
// ---------------------------------------------------------------------------

pub(super) fn task_list(list: &AdfTaskList, path: &mut PathStack, depth: usize) -> Outcome {
    // Checked here as well as on every block, because sub-lists nest without
    // passing through a block.
    if depth > MAX_NESTING_DEPTH {
        return Err(AdfValidationError::TooDeep {
            max_depth: MAX_NESTING_DEPTH,
            path: path.render(),
        });
    }
    check_extra_keys(&list.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    check_attrs_extra_keys(&list.attrs.other, LOCAL_ID_ATTRS_OWN_KEYS, path)?;
    check_not_empty(&list.content, "taskList", path)?;
    each(&list.content, path, |node, path| match node {
        AdfTaskNode::TaskItem(item) => task_item(item, path),
        AdfTaskNode::TaskList(list) => task_list(list, path, depth + 1),
        AdfTaskNode::Unknown(_) => Err(AdfValidationError::UnknownNode {
            path: path.render(),
        }),
    })
}

fn task_item(item: &AdfTaskItem, path: &mut PathStack) -> Outcome {
    check_extra_keys(&item.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    check_attrs_extra_keys(&item.attrs.other, ITEM_ATTRS_OWN_KEYS, path)?;
    validate_inlines(&item.content, path)
}

pub(super) fn decision_list(list: &AdfDecisionList, path: &mut PathStack) -> Outcome {
    check_extra_keys(&list.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    check_attrs_extra_keys(&list.attrs.other, LOCAL_ID_ATTRS_OWN_KEYS, path)?;
    check_not_empty(&list.content, "decisionList", path)?;
    each(&list.content, path, decision_item)
}

fn decision_item(item: &AdfDecisionItem, path: &mut PathStack) -> Outcome {
    check_extra_keys(&item.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    check_attrs_extra_keys(&item.attrs.other, ITEM_ATTRS_OWN_KEYS, path)?;
    validate_inlines(&item.content, path)
}

// ---------------------------------------------------------------------------
// Media.
// ---------------------------------------------------------------------------

pub(super) fn media_single(single: &AdfMediaSingle, path: &mut PathStack) -> Outcome {
    check_extra_keys(&single.other, ATTRS_AND_CONTENT_OWN_KEYS, path)?;
    if let Some(attrs) = &single.attrs {
        check_attrs_extra_keys(&attrs.other, MEDIA_SINGLE_ATTRS_OWN_KEYS, path)?;
        media_single_width(attrs, path)?;
    }
    check_not_empty(&single.content, "mediaSingle", path)?;

    for (index, child) in single.content.iter().enumerate() {
        path.push(Segment::Content(index));
        let name = match child {
            AdfMediaSingleChild::Media(child) => {
                media(child, path)?;
                "media"
            }
            AdfMediaSingleChild::Caption(child) => {
                caption(child, path)?;
                "caption"
            }
            AdfMediaSingleChild::Unknown(_) => {
                return Err(AdfValidationError::UnknownNode {
                    path: path.render(),
                });
            }
        };
        if !matches!((index, name), (0, "media") | (1, "caption")) {
            return Err(AdfValidationError::DisallowedChild {
                parent: "mediaSingle",
                child: name,
                path: path.render(),
            });
        }
        path.pop();
    }
    Ok(())
}

fn media_single_width(attrs: &AdfMediaSingleAttrs, path: &PathStack) -> Outcome {
    const NODE: &str = "mediaSingle";
    match (&attrs.width, attrs.width_type) {
        (None, Some(AdfMediaWidthType::Pixel)) => Err(AdfValidationError::MissingAttribute {
            node: NODE,
            attribute: "width",
            path: path.render(),
        }),
        (width, Some(AdfMediaWidthType::Pixel)) => {
            not_negative(width.as_ref(), NODE, "width", path)
        }
        (Some(width), _) if !in_range(width, MAX_PERCENT) => {
            Err(invalid(NODE, "width", "a percentage from 0 to 100", path))
        }
        _ => Ok(()),
    }
}

fn caption(caption: &AdfCaption, path: &mut PathStack) -> Outcome {
    check_extra_keys(&caption.other, CONTENT_OWN_KEYS, path)?;
    validate_inlines(&caption.content, path)
}

pub(super) fn media_group(group: &AdfMediaGroup, path: &mut PathStack) -> Outcome {
    check_extra_keys(&group.other, CONTENT_OWN_KEYS, path)?;
    check_not_empty(&group.content, "mediaGroup", path)?;
    each(&group.content, path, media)
}

fn media(media: &AdfMedia, path: &mut PathStack) -> Outcome {
    const NODE: &str = "media";
    let attrs = &media.attrs;
    check_extra_keys(&media.other, ATTRS_OWN_KEYS, path)?;
    check_attrs_extra_keys(&attrs.other, MEDIA_ATTRS_OWN_KEYS, path)?;

    if attrs.media_type == AdfMediaType::External {
        required(attrs.url.as_deref(), NODE, "url", path)?;
        for (attribute, value) in [("id", &attrs.id), ("collection", &attrs.collection)] {
            if value.is_some() {
                return Err(invalid(NODE, attribute, "none on an external media", path));
            }
        }
    } else {
        required(attrs.id.as_deref(), NODE, "id", path)?;
        // Present is enough: Jira's own collection name is often empty.
        if attrs.collection.is_none() {
            return Err(AdfValidationError::MissingAttribute {
                node: NODE,
                attribute: "collection",
                path: path.render(),
            });
        }
        if attrs.url.is_some() {
            return Err(invalid(
                NODE,
                "url",
                "none on a media that is not external",
                path,
            ));
        }
    }

    not_negative(attrs.width.as_ref(), NODE, "width", path)?;
    not_negative(attrs.height.as_ref(), NODE, "height", path)
}

// ---------------------------------------------------------------------------
// Inline nodes and cards.
// ---------------------------------------------------------------------------

pub(super) fn mention(mention: &AdfMention, path: &mut PathStack) -> Outcome {
    check_extra_keys(&mention.other, ATTRS_OWN_KEYS, path)?;
    check_attrs_extra_keys(&mention.attrs.other, MENTION_ATTRS_OWN_KEYS, path)?;
    required(Some(&mention.attrs.id), "mention", "id", path)
}

pub(super) fn emoji(emoji: &AdfEmoji, path: &mut PathStack) -> Outcome {
    check_extra_keys(&emoji.other, ATTRS_OWN_KEYS, path)?;
    check_attrs_extra_keys(&emoji.attrs.other, EMOJI_ATTRS_OWN_KEYS, path)?;
    required(Some(&emoji.attrs.short_name), "emoji", "shortName", path)
}

pub(super) fn date(date: &AdfDate, path: &mut PathStack) -> Outcome {
    check_extra_keys(&date.other, ATTRS_OWN_KEYS, path)?;
    check_attrs_extra_keys(&date.attrs.other, DATE_ATTRS_OWN_KEYS, path)?;
    required(Some(&date.attrs.timestamp), "date", "timestamp", path)?;
    if date.attrs.timestamp.parse::<i64>().is_err() {
        return Err(invalid(
            "date",
            "timestamp",
            "whole milliseconds since the Unix epoch",
            path,
        ));
    }
    Ok(())
}

pub(super) fn status(status: &AdfStatus, path: &mut PathStack) -> Outcome {
    check_extra_keys(&status.other, ATTRS_OWN_KEYS, path)?;
    check_attrs_extra_keys(&status.attrs.other, STATUS_ATTRS_OWN_KEYS, path)?;
    required(Some(&status.attrs.text), "status", "text", path)?;
    match &status.attrs.color {
        AdfStatusColor::Hex(color) if !is_hex_color(color) => Err(invalid(
            "status",
            "color",
            "one of the named colours or #rrggbb",
            path,
        )),
        _ => Ok(()),
    }
}

pub(super) fn inline_card(card: &AdfInlineCard, path: &mut PathStack) -> Outcome {
    check_extra_keys(&card.other, ATTRS_OWN_KEYS, path)?;
    card_target(&card.attrs, "inlineCard", path)
}

pub(super) fn block_card(card: &AdfBlockCard, path: &mut PathStack) -> Outcome {
    check_extra_keys(&card.other, ATTRS_OWN_KEYS, path)?;
    if card.attrs.other.contains_key("datasource") {
        // A search result, for which ADF makes the `url` optional.
        return check_attrs_extra_keys(&card.attrs.other, CARD_ATTRS_OWN_KEYS, path);
    }
    card_target(&card.attrs, "blockCard", path)
}

/// Requires a card to point at a `url` or to carry `data`, and not both.
fn card_target(attrs: &AdfCardAttrs, node: &'static str, path: &mut PathStack) -> Outcome {
    check_attrs_extra_keys(&attrs.other, CARD_ATTRS_OWN_KEYS, path)?;
    match (&attrs.url, attrs.other.contains_key("data")) {
        (Some(_), true) => Err(invalid(node, "url", "none on a card that has `data`", path)),
        (None, true) => Ok(()),
        (url, false) => required(url.as_deref(), node, "url", path),
    }
}

// ---------------------------------------------------------------------------
// Marks.
// ---------------------------------------------------------------------------

pub(super) fn color_mark(mark: &AdfColorMark, name: &'static str, path: &mut PathStack) -> Outcome {
    check_extra_keys(&mark.other, ATTRS_OWN_KEYS, path)?;
    check_attrs_extra_keys(&mark.attrs.other, COLOR_ATTRS_OWN_KEYS, path)?;
    if is_hex_color(&mark.attrs.color) {
        Ok(())
    } else {
        Err(invalid(name, "color", HEX_COLOR, path))
    }
}

pub(super) fn subsup(mark: &AdfSubsup, path: &mut PathStack) -> Outcome {
    check_extra_keys(&mark.other, ATTRS_OWN_KEYS, path)?;
    check_attrs_extra_keys(&mark.attrs.other, SUBSUP_ATTRS_OWN_KEYS, path)
}
