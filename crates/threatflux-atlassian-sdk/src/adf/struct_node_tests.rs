//! Tests for the struct-backed nodes: their wire form, what a read preserves,
//! and each rule [`AdfDocument::validate`] applies to them.

use serde_json::{json, Value};

use super::*;

/// A document whose only block is `block`.
fn doc(block: impl Into<AdfBlock>) -> AdfDocument {
    AdfDocument::new([block.into()])
}

/// A document whose only content is `inline`, in a paragraph.
fn inline_doc(inline: impl Into<AdfInline>) -> AdfDocument {
    doc(AdfBlock::paragraph([inline.into()]))
}

/// The JSON of a paragraph of `text`.
fn paragraph(text: &str) -> Value {
    json!({"type": "paragraph", "content": [{"type": "text", "text": text}]})
}

/// Asserts `block` is writable, serializes as `wire`, and is what `wire` parses
/// to.
fn assert_block(block: impl Into<AdfBlock>, wire: &Value) {
    let block = block.into();
    assert_eq!(doc(block.clone()).validate(), Ok(()), "{wire}");
    assert_eq!(&serde_json::to_value(&block).expect("serializes"), wire);
    assert_eq!(
        serde_json::from_value::<AdfBlock>(wire.clone()).expect("parses"),
        block
    );
}

/// The same for an inline node.
fn assert_inline(inline: impl Into<AdfInline>, wire: &Value) {
    let inline = inline.into();
    assert_eq!(inline_doc(inline.clone()).validate(), Ok(()), "{wire}");
    assert_eq!(&serde_json::to_value(&inline).expect("serializes"), wire);
    assert_eq!(
        serde_json::from_value::<AdfInline>(wire.clone()).expect("parses"),
        inline
    );
}

fn error_of(document: &AdfDocument) -> AdfValidationError {
    document
        .validate()
        .expect_err("document should not have validated")
}

/// Asserts `document` fails because `attribute` of `node` is missing.
#[track_caller]
fn assert_missing(document: &AdfDocument, node: &str, attribute: &str) {
    match error_of(document) {
        AdfValidationError::MissingAttribute {
            node: found_node,
            attribute: found_attribute,
            ..
        } => assert_eq!((found_node, found_attribute), (node, attribute)),
        other => panic!("expected a missing `{attribute}`, got {other:?}"),
    }
}

/// Asserts `document` fails because `attribute` of `node` holds a bad value.
#[track_caller]
fn assert_invalid(document: &AdfDocument, node: &str, attribute: &str) {
    match error_of(document) {
        AdfValidationError::InvalidAttribute {
            node: found_node,
            attribute: found_attribute,
            ..
        } => assert_eq!((found_node, found_attribute), (node, attribute)),
        other => panic!("expected an invalid `{attribute}`, got {other:?}"),
    }
}

/// Asserts `document` fails because `node` has no children.
#[track_caller]
fn assert_empty(document: &AdfDocument, node: &str) {
    match error_of(document) {
        AdfValidationError::EmptyContent { node: found, .. } => assert_eq!(found, node),
        other => panic!("expected an empty `{node}`, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Wire form.
// ---------------------------------------------------------------------------

#[test]
fn a_table_with_every_modelled_attribute() {
    let table = AdfTable::new([
        AdfTableRow::header_text(["Package", ""]),
        AdfTableRow::new([AdfTableCell::text("openssl")
            .with_colspan(2)
            .with_rowspan(1)
            .with_colwidth([220, 110])
            .with_background("#deebff")]),
        AdfTableRow::new([]),
    ])
    .with_layout(AdfTableLayout::FullWidth)
    .with_display_mode(AdfTableDisplayMode::Fixed)
    .with_number_column(true)
    .with_width(760);

    assert_block(
        table,
        &json!({
            "type": "table",
            "attrs": {
                "layout": "full-width", "displayMode": "fixed",
                "isNumberColumnEnabled": true, "width": 760
            },
            "content": [
                {"type": "tableRow", "content": [
                    {"type": "tableHeader", "content": [paragraph("Package")]},
                    // Not an empty `text` node and not an empty cell: both are
                    // illegal, and an empty string is an ordinary thing to put in
                    // a table.
                    {"type": "tableHeader", "content": [{"type": "paragraph"}]}
                ]},
                {"type": "tableRow", "content": [
                    {"type": "tableCell",
                     "attrs": {"colspan": 2, "rowspan": 1, "colwidth": [220, 110],
                               "background": "#deebff"},
                     "content": [paragraph("openssl")]}
                ]},
                {"type": "tableRow", "content": []}
            ]
        }),
    );
}

#[test]
fn every_table_layout_has_its_adf_spelling() {
    for (layout, spelling) in [
        (AdfTableLayout::Default, "default"),
        (AdfTableLayout::Wide, "wide"),
        (AdfTableLayout::FullWidth, "full-width"),
        (AdfTableLayout::Center, "center"),
        (AdfTableLayout::AlignStart, "align-start"),
        (AdfTableLayout::AlignEnd, "align-end"),
    ] {
        assert_eq!(
            serde_json::to_value(layout).expect("serializes"),
            json!(spelling)
        );
    }
}

#[test]
fn a_panel_of_each_type() {
    for (panel_type, spelling) in [
        (AdfPanelType::Info, "info"),
        (AdfPanelType::Note, "note"),
        (AdfPanelType::Tip, "tip"),
        (AdfPanelType::Success, "success"),
        (AdfPanelType::Warning, "warning"),
        (AdfPanelType::Error, "error"),
        (AdfPanelType::Custom, "custom"),
    ] {
        assert_block(
            AdfBlock::panel(panel_type, [AdfBlock::paragraph_text("x")]),
            &json!({"type": "panel", "attrs": {"panelType": spelling},
                    "content": [paragraph("x")]}),
        );
    }
}

#[test]
fn a_custom_panel_carries_its_colour_and_icon() {
    let panel = AdfPanel::new(AdfPanelType::Custom, [AdfBlock::paragraph_text("x")])
        .with_color("#ffe0b2")
        .with_icon(":rocket:")
        .with_icon_id("1f680")
        .with_icon_text("\u{1f680}");
    assert_block(
        panel,
        &json!({
            "type": "panel",
            "attrs": {
                "panelType": "custom", "panelColor": "#ffe0b2", "panelIcon": ":rocket:",
                "panelIconId": "1f680", "panelIconText": "\u{1f680}"
            },
            "content": [paragraph("x")]
        }),
    );
}

#[test]
fn expands_with_and_without_a_title() {
    assert_block(
        AdfBlock::expand(
            "Outer",
            [AdfBlock::nested_expand(
                "Inner",
                [AdfBlock::paragraph_text("x")],
            )],
        ),
        &json!({
            "type": "expand", "attrs": {"title": "Outer"}, "content": [
                {"type": "nestedExpand", "attrs": {"title": "Inner"}, "content": [paragraph("x")]}
            ]
        }),
    );
    // ADF makes `attrs` optional on the one and required on the other.
    assert_block(
        AdfExpand::new([AdfNestedExpand::new([AdfBlock::paragraph_text("x")]).into()]),
        &json!({"type": "expand", "content": [
            {"type": "nestedExpand", "attrs": {}, "content": [paragraph("x")]}
        ]}),
    );
}

#[test]
fn a_task_list_with_a_sub_list() {
    let list = AdfTaskList::new(
        "t",
        [
            AdfTaskNode::from(AdfTaskItem::text("t-1", "ship").with_state(AdfTaskState::Done)),
            AdfTaskList::new("s", [AdfTaskItem::new("s-1", [])]).into(),
        ],
    );
    assert_block(
        list,
        &json!({
            "type": "taskList", "attrs": {"localId": "t"}, "content": [
                {"type": "taskItem", "attrs": {"localId": "t-1", "state": "DONE"},
                 "content": [{"type": "text", "text": "ship"}]},
                {"type": "taskList", "attrs": {"localId": "s"}, "content": [
                    {"type": "taskItem", "attrs": {"localId": "s-1", "state": "TODO"}}
                ]}
            ]
        }),
    );
}

#[test]
fn a_decision_list() {
    assert_block(
        AdfBlock::decision_list(
            "d",
            [
                AdfDecisionItem::text("d-1", "pin it"),
                AdfDecisionItem::new("d-2", []).with_state("UNDECIDED"),
            ],
        ),
        &json!({
            "type": "decisionList", "attrs": {"localId": "d"}, "content": [
                {"type": "decisionItem", "attrs": {"localId": "d-1", "state": "DECIDED"},
                 "content": [{"type": "text", "text": "pin it"}]},
                {"type": "decisionItem", "attrs": {"localId": "d-2", "state": "UNDECIDED"}}
            ]
        }),
    );
}

#[test]
fn media_by_id_and_by_url() {
    let file = AdfMedia::file("m-1", "").with_size(1200, 630);
    assert_block(
        AdfMediaSingle::new(AdfMediaLayout::WrapLeft, file)
            .with_width_percent(50)
            .with_caption([AdfInline::text("Errors")]),
        &json!({
            "type": "mediaSingle",
            "attrs": {"layout": "wrap-left", "width": 50, "widthType": "percentage"},
            "content": [
                {"type": "media", "attrs": {
                    "type": "file", "id": "m-1", "collection": "", "width": 1200, "height": 630
                }},
                {"type": "caption", "content": [{"type": "text", "text": "Errors"}]}
            ]
        }),
    );
    assert_block(
        AdfMediaSingle::new(
            AdfMediaLayout::Wide,
            AdfMedia::external("https://example.test/a.png").with_alt("a graph"),
        )
        .with_width_pixels(640),
        &json!({
            "type": "mediaSingle",
            "attrs": {"layout": "wide", "width": 640, "widthType": "pixel"},
            "content": [{"type": "media", "attrs": {
                "type": "external", "url": "https://example.test/a.png", "alt": "a graph"
            }}]
        }),
    );
    assert_block(
        AdfBlock::media_group([AdfMedia::file("a", "c"), AdfMedia::link("b", "c")]),
        &json!({"type": "mediaGroup", "content": [
            {"type": "media", "attrs": {"type": "file", "id": "a", "collection": "c"}},
            {"type": "media", "attrs": {"type": "link", "id": "b", "collection": "c"}}
        ]}),
    );
    assert_eq!(
        AdfBlock::media_single(AdfMedia::file("a", "c")),
        AdfMediaSingle::new(AdfMediaLayout::Center, AdfMedia::file("a", "c")).into()
    );
}

#[test]
fn the_inline_nodes() {
    assert_inline(
        AdfMention::new("557058:x").with_text("@Mia"),
        &json!({"type": "mention", "attrs": {"id": "557058:x", "text": "@Mia"}}),
    );
    assert_inline(
        AdfInline::mention("557058:x"),
        &json!({"type": "mention", "attrs": {"id": "557058:x"}}),
    );
    assert_inline(
        AdfEmoji::new(":tada:")
            .with_id("1f389")
            .with_text("\u{1f389}"),
        &json!({"type": "emoji",
                "attrs": {"shortName": ":tada:", "id": "1f389", "text": "\u{1f389}"}}),
    );
    assert_inline(
        AdfInline::emoji(":tada:"),
        &json!({"type": "emoji", "attrs": {"shortName": ":tada:"}}),
    );
    // A string, though it holds a number: that is what the schema asks for.
    assert_inline(
        AdfInline::date_from_millis(1_582_152_559_000),
        &json!({"type": "date", "attrs": {"timestamp": "1582152559000"}}),
    );
    assert_inline(
        AdfInline::date_from_millis(-86_400_000),
        &json!({"type": "date", "attrs": {"timestamp": "-86400000"}}),
    );
    assert_inline(
        AdfInline::inline_card("https://example.test/KAN-1"),
        &json!({"type": "inlineCard", "attrs": {"url": "https://example.test/KAN-1"}}),
    );
    assert_block(
        AdfBlock::block_card("https://example.test/KAN-1"),
        &json!({"type": "blockCard", "attrs": {"url": "https://example.test/KAN-1"}}),
    );
}

#[test]
fn a_status_in_each_colour() {
    for (color, spelling) in [
        (AdfStatusColor::Neutral, "neutral"),
        (AdfStatusColor::Purple, "purple"),
        (AdfStatusColor::Blue, "blue"),
        (AdfStatusColor::Red, "red"),
        (AdfStatusColor::Yellow, "yellow"),
        (AdfStatusColor::Green, "green"),
        (AdfStatusColor::Hex("#00B8d9".to_string()), "#00B8d9"),
    ] {
        assert_inline(
            AdfInline::status("OPEN", color),
            &json!({"type": "status", "attrs": {"text": "OPEN", "color": spelling}}),
        );
    }
}

#[test]
fn the_marks_with_attributes() {
    for (mark, wire) in [
        (
            AdfMark::text_color("#ff5630"),
            json!({"type": "textColor", "attrs": {"color": "#ff5630"}}),
        ),
        (
            AdfMark::background_color("#FFF0B3"),
            json!({"type": "backgroundColor", "attrs": {"color": "#FFF0B3"}}),
        ),
        (
            AdfMark::subscript(),
            json!({"type": "subsup", "attrs": {"type": "sub"}}),
        ),
        (
            AdfMark::superscript(),
            json!({"type": "subsup", "attrs": {"type": "sup"}}),
        ),
    ] {
        assert_inline(
            AdfInline::text_with_marks("x", [AdfMark::Strong, mark]),
            &json!({"type": "text", "text": "x", "marks": [{"type": "strong"}, wire]}),
        );
    }
}

// ---------------------------------------------------------------------------
// What a read preserves.
// ---------------------------------------------------------------------------

/// Every struct-backed block, with attributes and keys no field holds.
fn blocks_with_extra_keys() -> Vec<Value> {
    vec![
        json!({
            "type": "table",
            "marks": [{"type": "fragment", "attrs": {"localId": "f"}}],
            "attrs": {"localId": "t", "width": 760.5, "future": {"a": [1, 2.0]}},
            "content": [{
                "type": "tableRow", "attrs": {"localId": "r"}, "future": 1,
                "content": [
                    {"type": "tableHeader", "attrs": {}, "content": [{"type": "paragraph"}]},
                    {"type": "tableCell", "future": true,
                     "attrs": {"localId": "c", "valign": "top", "colwidth": [100, 33.5]},
                     "content": [{"type": "paragraph", "attrs": {"localId": "p"}}]}
                ]
            }]
        }),
        json!({
            "type": "panel", "future": "x",
            "attrs": {"panelType": "info", "localId": "p"},
            "content": [paragraph("x")]
        }),
        json!({
            "type": "expand",
            "marks": [{"type": "breakout", "attrs": {"mode": "wide"}}],
            "attrs": {"title": "", "localId": "e"},
            "content": [
                {"type": "nestedExpand", "marks": [], "attrs": {"localId": "n"},
                 "content": [paragraph("x")]}
            ]
        }),
        json!({
            "type": "taskList", "future": 1, "attrs": {"localId": "", "x": 1},
            "content": [
                {"type": "taskItem", "future": 2,
                 "attrs": {"localId": "a", "state": "DONE", "x": [null]},
                 "content": [{"type": "mention", "attrs": {"id": "1", "localId": "m"}}]},
                {"type": "taskList", "attrs": {"localId": "s", "y": 2}, "content": [
                    {"type": "taskItem", "attrs": {"localId": "b", "state": "TODO"}}
                ]}
            ]
        }),
        json!({
            "type": "decisionList", "future": 1, "attrs": {"localId": "d", "x": 1},
            "content": [{"type": "decisionItem", "future": 2,
                         "attrs": {"localId": "a", "state": "", "x": 1}}]
        }),
        json!({
            "type": "mediaSingle",
            "marks": [{"type": "link", "attrs": {"href": "https://example.test"}}],
            "attrs": {"layout": "align-end", "localId": "s", "width": 33.3},
            "content": [
                {"type": "media", "marks": [{"type": "border",
                                             "attrs": {"size": 1, "color": "#091e4224"}}],
                 "attrs": {"type": "file", "id": "i", "collection": "c", "localId": "m",
                           "occurrenceKey": "o", "width": 10, "height": 10.0}},
                {"type": "caption", "attrs": {"localId": "k"},
                 "content": [{"type": "text", "text": "x"}]}
            ]
        }),
        json!({
            "type": "mediaGroup", "future": 1,
            "content": [{"type": "media", "attrs": {
                "type": "link", "id": "i", "collection": "", "__fileName": "a.txt"
            }}]
        }),
        json!({"type": "blockCard", "attrs": {"url": "https://example.test", "localId": "b"}}),
        json!({"type": "blockCard", "attrs": {"data": {"@type": "Document", "n": null}}}),
        json!({"type": "blockCard", "attrs": {
            "url": "https://example.test/issues", "layout": "wide", "width": 100,
            "datasource": {"id": "x", "parameters": {"jql": "k"}, "views": [{"type": "table"}]}
        }}),
        json!({"type": "blockCard", "attrs": {
            "datasource": {"id": "x", "parameters": {}, "views": [{"type": "table"}]}
        }}),
    ]
}

/// Every struct-backed inline node and mark, likewise.
fn inlines_with_extra_keys() -> Vec<Value> {
    let annotation = json!([{"type": "annotation",
                             "attrs": {"id": "a", "annotationType": "inlineComment"}}]);
    vec![
        json!({"type": "mention", "marks": annotation, "attrs": {
            "id": "1", "text": "@Mia", "localId": "m", "accessLevel": "", "userType": "APP"
        }}),
        json!({"type": "emoji", "marks": annotation,
               "attrs": {"shortName": ":x:", "localId": "e"}}),
        json!({"type": "date", "future": 1,
               "attrs": {"timestamp": "1582152559000", "localId": "d"}}),
        json!({"type": "status", "future": 1, "attrs": {
            "text": "OPEN", "color": "neutral", "localId": "s", "style": "bold"
        }}),
        json!({"type": "inlineCard", "future": 1,
               "attrs": {"url": "https://example.test", "localId": "c"}}),
        json!({"type": "inlineCard", "attrs": {"data": {"@type": "Document"}}}),
        json!({"type": "text", "text": "x", "marks": [
            {"type": "textColor", "future": 1, "attrs": {"color": "#ff5630", "x": 1}},
            {"type": "backgroundColor", "future": 1, "attrs": {"color": "#ff5630", "x": 1}},
            {"type": "subsup", "future": 1, "attrs": {"type": "sub", "x": 1}}
        ]}),
    ]
}

#[test]
fn every_node_keeps_the_keys_no_field_holds_and_stays_writable() {
    for wire in blocks_with_extra_keys() {
        let block: AdfBlock = serde_json::from_value(wire.clone()).expect("parses");
        assert!(!matches!(block, AdfBlock::Unknown(_)), "not typed: {wire}");
        assert_eq!(serde_json::to_value(&block).expect("serializes"), wire);
        assert_eq!(doc(block).validate(), Ok(()), "{wire}");
    }
    for wire in inlines_with_extra_keys() {
        let inline: AdfInline = serde_json::from_value(wire.clone()).expect("parses");
        assert!(
            !matches!(inline, AdfInline::Unknown(_)),
            "not typed: {wire}"
        );
        if let AdfInline::Text { marks, .. } = &inline {
            assert!(!marks.iter().any(|mark| matches!(mark, AdfMark::Unknown(_))));
        }
        assert_eq!(serde_json::to_value(&inline).expect("serializes"), wire);
        assert_eq!(inline_doc(inline).validate(), Ok(()), "{wire}");
    }
}

#[test]
fn a_node_whose_typed_form_would_lose_something_is_kept_raw() {
    // Each of these round-tripped exactly while the node type had no variant, so
    // each still has to. The typed form cannot hold the detail, so there is none.
    let raw_blocks = [
        json!({"type": "table", "content": [{"type": "tableRow", "content": [
            {"type": "tableCell", "content": [{"type": "paragraph", "content": []}]}
        ]}]}),
        json!({"type": "table", "attrs": {"width": null}, "content": []}),
        json!({"type": "table", "content": [{"type": "tableRow", "content": [
            {"type": "tableCell", "content": [{"type": "rule", "attrs": {"localId": "r"}}]}
        ]}]}),
        json!({"type": "panel", "attrs": {"panelType": "info"}, "content": [
            {"type": "paragraph", "content": [
                {"type": "text", "text": "a"},
                {"type": "hardBreak", "attrs": {"text": "\n"}}
            ]}
        ]}),
        json!({"type": "expand", "attrs": null, "content": []}),
        json!({"type": "mediaSingle", "attrs": {"layout": "center"}, "content": [
            {"type": "media",
             "attrs": {"type": "file", "id": "a", "collection": "c", "alt": null}}
        ]}),
    ];
    for wire in raw_blocks {
        let block: AdfBlock = serde_json::from_value(wire.clone()).expect("parses");
        assert_eq!(serde_json::to_value(&block).expect("serializes"), wire);
        assert!(
            doc(block).validate().is_err(),
            "a raw node must be refused: {wire}"
        );
    }
}

#[test]
fn a_raw_node_does_not_drag_its_typed_surroundings_down() {
    // The comparison is made per node, so the smallest one that needs it is the
    // one that stays raw.
    let wire = json!({"type": "table", "content": [{"type": "tableRow", "content": [
        {"type": "tableCell", "content": [
            {"type": "panel", "attrs": {"panelType": "info", "panelIcon": null},
             "content": [paragraph("x")]}
        ]}
    ]}]});
    let block: AdfBlock = serde_json::from_value(wire.clone()).expect("parses");
    assert_eq!(serde_json::to_value(&block).expect("serializes"), wire);
    let AdfBlock::Table(table) = &block else {
        panic!("the table is still typed");
    };
    assert!(matches!(
        table.content[0].content[0].content[0],
        AdfBlock::Unknown(_)
    ));
    assert_eq!(
        error_of(&doc(block)),
        AdfValidationError::UnknownNode {
            path: "doc.content[0].content[0].content[0].content[0]".to_string()
        }
    );
}

#[test]
fn a_value_no_field_can_hold_leaves_the_node_raw() {
    for wire in [
        json!({"type": "table"}),
        json!({"type": "table", "attrs": {"layout": "spiral"}, "content": []}),
        json!({"type": "table", "content": [{"type": "paragraph"}]}),
        json!({"type": "panel", "content": [paragraph("x")]}),
        json!({"type": "panel", "attrs": {"panelType": "loud"}, "content": [paragraph("x")]}),
        json!({"type": "nestedExpand", "content": [paragraph("x")]}),
        json!({"type": "taskList", "content": []}),
        json!({"type": "decisionList", "attrs": {"localId": "d"}, "content": [
            {"type": "taskItem", "attrs": {"localId": "a", "state": "TODO"}}
        ]}),
        json!({"type": "mediaSingle", "attrs": {"layout": "center"}}),
        json!({"type": "blockCard"}),
    ] {
        let block: AdfBlock = serde_json::from_value(wire.clone()).expect("parses");
        assert!(matches!(block, AdfBlock::Unknown(_)), "typed: {wire}");
        assert_eq!(serde_json::to_value(&block).expect("serializes"), wire);
    }
    for wire in [
        json!({"type": "mention", "attrs": {}}),
        json!({"type": "date", "attrs": {"timestamp": 1}}),
        json!({"type": "status", "attrs": {"text": "x"}}),
    ] {
        let inline: AdfInline = serde_json::from_value(wire.clone()).expect("parses");
        assert!(matches!(inline, AdfInline::Unknown(_)), "typed: {wire}");
        assert_eq!(serde_json::to_value(&inline).expect("serializes"), wire);
    }
}

#[test]
fn unmodelled_children_are_kept_and_refused() {
    for wire in [
        json!({"type": "taskList", "attrs": {"localId": "t"}, "content": [
            {"type": "blockTaskItem", "attrs": {"localId": "b", "state": "TODO"},
             "content": [paragraph("x")]}
        ]}),
        json!({"type": "mediaSingle", "attrs": {"layout": "center"}, "content": [
            {"type": "hologram", "attrs": {"id": "x"}}
        ]}),
    ] {
        let block: AdfBlock = serde_json::from_value(wire.clone()).expect("parses");
        assert!(!matches!(block, AdfBlock::Unknown(_)), "not typed: {wire}");
        assert_eq!(serde_json::to_value(&block).expect("serializes"), wire);
        assert_eq!(
            error_of(&doc(block)),
            AdfValidationError::UnknownNode {
                path: "doc.content[0].content[0]".to_string()
            }
        );
    }
}

// ---------------------------------------------------------------------------
// Validation: nesting.
// ---------------------------------------------------------------------------

/// One valid block of every type this crate models.
fn one_of_each_block() -> Vec<AdfBlock> {
    let text = || AdfBlock::paragraph_text("x");
    vec![
        text(),
        AdfBlock::heading_text(1, "x"),
        AdfBlock::bullet_list([AdfListItem::text("x")]),
        AdfBlock::ordered_list([AdfListItem::text("x")]),
        AdfBlock::code_block("x"),
        AdfBlock::blockquote([text()]),
        AdfBlock::rule(),
        AdfBlock::table([AdfTableRow::text(["x"])]),
        AdfBlock::panel(AdfPanelType::Info, [text()]),
        AdfBlock::expand("x", [text()]),
        AdfBlock::nested_expand("x", [text()]),
        AdfBlock::task_list("t", [AdfTaskItem::text("a", "x")]),
        AdfBlock::decision_list("d", [AdfDecisionItem::text("a", "x")]),
        AdfBlock::media_single(AdfMedia::file("a", "c")),
        AdfBlock::media_group([AdfMedia::file("a", "c")]),
        AdfBlock::block_card("https://example.test"),
    ]
}

#[test]
fn each_container_refuses_exactly_the_blocks_adf_does_not_allow_in_it() {
    type Wrap = fn(AdfBlock) -> AdfBlock;
    let cases: [(&str, Wrap, &[&str]); 8] = [
        ("doc", |block| block, &["nestedExpand"]),
        (
            "tableCell",
            |block| AdfBlock::table([AdfTableRow::new([AdfTableCell::new([block])])]),
            &["table", "expand"],
        ),
        (
            "tableHeader",
            |block| AdfBlock::table([AdfTableRow::new([AdfTableCell::header([block])])]),
            &["table", "expand"],
        ),
        (
            "panel",
            |block| AdfBlock::panel(AdfPanelType::Info, [block]),
            &["blockquote", "table", "panel", "expand", "nestedExpand"],
        ),
        (
            "expand",
            |block| AdfBlock::expand("x", [block]),
            &["expand"],
        ),
        (
            "nestedExpand",
            |block| AdfBlock::expand("x", [AdfBlock::nested_expand("x", [block])]),
            &["table", "expand", "nestedExpand", "blockCard"],
        ),
        (
            "listItem",
            |block| AdfBlock::bullet_list([AdfListItem::new([block])]),
            &[
                "heading",
                "blockquote",
                "rule",
                "table",
                "panel",
                "expand",
                "nestedExpand",
                "decisionList",
                "mediaGroup",
                "blockCard",
            ],
        ),
        (
            "blockquote",
            |block| AdfBlock::blockquote([block]),
            &[
                "heading",
                "blockquote",
                "rule",
                "table",
                "panel",
                "expand",
                "nestedExpand",
                "taskList",
                "decisionList",
                "blockCard",
            ],
        ),
    ];

    for (parent, wrap, expected) in cases {
        let mut refused = Vec::new();
        for block in one_of_each_block() {
            match doc(wrap(block)).validate() {
                Ok(()) => {}
                Err(AdfValidationError::DisallowedChild {
                    parent: found,
                    child,
                    ..
                }) => {
                    assert_eq!(found, parent);
                    refused.push(child);
                }
                Err(other) => panic!("unexpected error inside a {parent}: {other:?}"),
            }
        }
        assert_eq!(refused, expected, "inside a {parent}");
    }
}

#[test]
fn a_nesting_error_points_at_the_child() {
    let document = doc(AdfBlock::table([AdfTableRow::new([
        AdfTableCell::text("ok"),
        AdfTableCell::new([
            AdfBlock::paragraph_text("ok"),
            AdfBlock::table([AdfTableRow::text(["x"])]),
        ]),
    ])]));
    assert_eq!(
        error_of(&document),
        AdfValidationError::DisallowedChild {
            parent: "tableCell",
            child: "table",
            path: "doc.content[0].content[0].content[1].content[1]".to_string()
        }
    );
}

#[test]
fn a_code_block_refuses_every_inline_node_but_text() {
    for inline in [
        AdfInline::hard_break(),
        AdfInline::mention("1"),
        AdfInline::emoji(":x:"),
        AdfInline::date_from_millis(0),
        AdfInline::status("x", AdfStatusColor::Red),
        AdfInline::inline_card("https://example.test"),
    ] {
        let child = inline.node_name();
        let document = doc(AdfBlock::CodeBlock {
            attrs: None,
            content: vec![inline],
            other: AdfExtraKeys::new(),
        });
        assert_eq!(
            error_of(&document),
            AdfValidationError::DisallowedChild {
                parent: "codeBlock",
                child,
                path: "doc.content[0].content[0]".to_string()
            }
        );
    }
}

#[test]
fn the_inline_nodes_are_legal_wherever_text_is() {
    let line = || {
        [
            AdfInline::text("x"),
            AdfInline::hard_break(),
            AdfInline::mention("1"),
            AdfInline::emoji(":x:"),
            AdfInline::date_from_millis(0),
            AdfInline::status("x", AdfStatusColor::Red),
            AdfInline::inline_card("https://example.test"),
        ]
    };
    let document = AdfDocument::new([
        AdfBlock::paragraph(line()),
        AdfBlock::heading(2, line()),
        AdfBlock::task_list("t", [AdfTaskItem::new("a", line())]),
        AdfBlock::decision_list("d", [AdfDecisionItem::new("a", line())]),
        AdfMediaSingle::new(AdfMediaLayout::Center, AdfMedia::file("a", "c"))
            .with_caption(line())
            .into(),
    ]);
    assert_eq!(document.validate(), Ok(()));
}

#[test]
fn bad_inline_content_is_found_inside_items_and_captions() {
    let empty = || [AdfInline::text("")];
    for block in [
        AdfBlock::task_list("t", [AdfTaskItem::new("a", empty())]),
        AdfBlock::decision_list("d", [AdfDecisionItem::new("a", empty())]),
    ] {
        assert_eq!(
            error_of(&doc(block)),
            AdfValidationError::EmptyText {
                path: "doc.content[0].content[0].content[0]".to_string()
            }
        );
    }
    let single = AdfMediaSingle::new(AdfMediaLayout::Center, AdfMedia::file("a", "c"));
    assert_eq!(
        error_of(&doc(single.with_caption(empty()))),
        AdfValidationError::EmptyText {
            path: "doc.content[0].content[1].content[0]".to_string()
        }
    );
}

#[test]
fn a_media_single_holds_one_media_and_then_at_most_one_caption() {
    let media = || AdfMediaSingleChild::Media(AdfMedia::file("a", "c"));
    let caption = || AdfMediaSingleChild::Caption(AdfCaption::new([]));
    let with = |content: Vec<AdfMediaSingleChild>| {
        let mut single = AdfMediaSingle::new(AdfMediaLayout::Center, AdfMedia::file("a", "c"));
        single.content = content;
        doc(single)
    };

    assert_eq!(with(vec![media()]).validate(), Ok(()));
    assert_eq!(with(vec![media(), caption()]).validate(), Ok(()));
    for (content, child, index) in [
        (vec![caption()], "caption", 0),
        (vec![media(), media()], "media", 1),
        (vec![media(), caption(), caption()], "caption", 2),
    ] {
        assert_eq!(
            error_of(&with(content)),
            AdfValidationError::DisallowedChild {
                parent: "mediaSingle",
                child,
                path: format!("doc.content[0].content[{index}]")
            }
        );
    }
    assert_empty(&with(Vec::new()), "mediaSingle");
}

#[test]
fn a_container_with_no_children_is_refused() {
    let no_tasks: [AdfTaskItem; 0] = [];
    for (block, node) in [
        (AdfBlock::blockquote([]), "blockquote"),
        (AdfBlock::table([]), "table"),
        (
            AdfBlock::table([AdfTableRow::new([AdfTableCell::new([])])]),
            "tableCell",
        ),
        (
            AdfBlock::table([AdfTableRow::new([AdfTableCell::header([])])]),
            "tableHeader",
        ),
        (AdfBlock::panel(AdfPanelType::Info, []), "panel"),
        (AdfBlock::expand("x", []), "expand"),
        (
            AdfBlock::expand("x", [AdfBlock::nested_expand("x", [])]),
            "nestedExpand",
        ),
        (AdfBlock::task_list("t", no_tasks), "taskList"),
        (AdfBlock::decision_list("d", []), "decisionList"),
        (AdfBlock::media_group([]), "mediaGroup"),
    ] {
        assert_empty(&doc(block), node);
    }
}

#[test]
fn nesting_through_the_new_containers_counts_toward_the_limit() {
    // Of the nodes added here, only a `taskList` may hold itself. It does so
    // without passing through a block, so it needs a depth check of its own.
    let mut list = AdfTaskList::new("t", [AdfTaskItem::text("a", "x")]);
    for _ in 1..MAX_NESTING_DEPTH {
        list = AdfTaskList::new("t", [list]);
    }
    assert_eq!(doc(list.clone()).validate(), Ok(()));
    assert!(matches!(
        error_of(&doc(AdfTaskList::new("t", [list]))),
        AdfValidationError::TooDeep {
            max_depth: MAX_NESTING_DEPTH,
            ..
        }
    ));

    // A table spends three levels before its first paragraph.
    let nest = |levels: usize| {
        (0..levels).fold(AdfBlock::paragraph_text("x"), |inner, _| {
            AdfBlock::bullet_list([AdfListItem::new([inner])])
        })
    };
    let in_table = |inner| {
        doc(AdfBlock::table([AdfTableRow::new([AdfTableCell::new([
            inner,
        ])])]))
    };
    let most = (MAX_NESTING_DEPTH - 4) / 2;
    assert_eq!(in_table(nest(most)).validate(), Ok(()));
    assert!(matches!(
        error_of(&in_table(nest(most + 1))),
        AdfValidationError::TooDeep { .. }
    ));
}

// ---------------------------------------------------------------------------
// Validation: attributes and marks.
// ---------------------------------------------------------------------------

#[test]
fn table_numbers_have_to_make_sense() {
    let with = |cell: AdfTableCell| doc(AdfBlock::table([AdfTableRow::new([cell])]));
    assert_invalid(
        &with(AdfTableCell::text("x").with_colspan(0)),
        "tableCell",
        "colspan",
    );
    assert_invalid(
        &with(AdfTableCell::header_text("x").with_rowspan(0)),
        "tableHeader",
        "rowspan",
    );
    assert_invalid(
        &with(AdfTableCell::text("x").with_colwidth([10, -1])),
        "tableCell",
        "colwidth",
    );
    assert_invalid(
        &doc(AdfTable::new([AdfTableRow::text(["x"])]).with_width(-1)),
        "table",
        "width",
    );
    // Zero is what an unset column width looks like.
    assert_eq!(
        with(AdfTableCell::text("x").with_colwidth([0])).validate(),
        Ok(())
    );
}

#[test]
fn a_cell_or_panel_colour_is_not_checked() {
    // Atlassian's schema takes any string for these two.
    let document = AdfDocument::new([
        AdfBlock::table([AdfTableRow::new([
            AdfTableCell::text("x").with_background("rgb(222, 235, 255)")
        ])]),
        AdfPanel::new(AdfPanelType::Custom, [AdfBlock::paragraph_text("x")])
            .with_color("teal")
            .into(),
    ]);
    assert_eq!(document.validate(), Ok(()));
}

#[test]
fn a_media_single_width_has_to_fit_its_unit() {
    let single = || AdfMediaSingle::new(AdfMediaLayout::Center, AdfMedia::file("a", "c"));
    assert_eq!(doc(single().with_width_percent(100)).validate(), Ok(()));
    assert_eq!(doc(single().with_width_pixels(1000)).validate(), Ok(()));
    assert_invalid(
        &doc(single().with_width_percent(101)),
        "mediaSingle",
        "width",
    );
    assert_invalid(
        &doc(single().with_width_percent(-1)),
        "mediaSingle",
        "width",
    );
    assert_invalid(&doc(single().with_width_pixels(-1)), "mediaSingle", "width");

    // With no unit it is a percentage, so the same ceiling applies.
    let mut no_unit = single().with_width_pixels(1000);
    no_unit.attrs.as_mut().expect("has attrs").width_type = None;
    assert_invalid(&doc(no_unit), "mediaSingle", "width");

    let mut no_width = single();
    no_width.attrs.as_mut().expect("has attrs").width_type = Some(AdfMediaWidthType::Pixel);
    assert_missing(&doc(no_width), "mediaSingle", "width");
}

#[test]
fn a_media_needs_the_reference_its_kind_calls_for_and_no_other() {
    let group = |media: AdfMedia| doc(AdfBlock::media_group([media]));

    assert_missing(&group(AdfMedia::file("", "c")), "media", "id");
    assert_missing(&group(AdfMedia::external(" ")), "media", "url");

    let mut no_collection = AdfMedia::link("a", "c");
    no_collection.attrs.collection = None;
    assert_missing(&group(no_collection), "media", "collection");

    let mut file_with_url = AdfMedia::file("a", "c");
    file_with_url.attrs.url = Some("https://example.test".to_string());
    assert_invalid(&group(file_with_url), "media", "url");

    let mut external_with_id = AdfMedia::external("https://example.test/a.png");
    external_with_id.attrs.id = Some("a".to_string());
    assert_invalid(&group(external_with_id), "media", "id");

    let mut external_with_collection = AdfMedia::external("https://example.test/a.png");
    external_with_collection.attrs.collection = Some(String::new());
    assert_invalid(&group(external_with_collection), "media", "collection");

    let sized = |width, height| group(AdfMedia::file("a", "c").with_size(width, height));
    assert_invalid(&sized(-1, 1), "media", "width");
    assert_invalid(&sized(1, -1), "media", "height");
}

#[test]
fn an_inline_node_needs_its_required_attribute() {
    assert_missing(&inline_doc(AdfInline::mention(" ")), "mention", "id");
    assert_missing(&inline_doc(AdfInline::emoji("")), "emoji", "shortName");
    assert_missing(
        &inline_doc(AdfInline::status("", AdfStatusColor::Red)),
        "status",
        "text",
    );
    assert_missing(&inline_doc(AdfInline::inline_card("")), "inlineCard", "url");
    assert_missing(&doc(AdfBlock::block_card(" ")), "blockCard", "url");
}

#[test]
fn a_date_is_whole_milliseconds() {
    let with = |timestamp: &str| {
        let mut date = AdfDate::from_millis(0);
        date.attrs.timestamp = timestamp.to_string();
        inline_doc(date)
    };
    assert_missing(&with(""), "date", "timestamp");
    for timestamp in ["2026-12-29", "1582152559.5", "soon"] {
        assert_invalid(&with(timestamp), "date", "timestamp");
    }
}

#[test]
fn a_card_points_at_one_thing() {
    let mut both = AdfInlineCard::new("https://example.test");
    both.attrs.other.insert("data".to_string(), json!({}));
    assert_invalid(&inline_doc(both), "inlineCard", "url");

    let mut both = AdfBlockCard::new("https://example.test");
    both.attrs.other.insert("data".to_string(), json!({}));
    assert_invalid(&doc(both), "blockCard", "url");
}

#[test]
fn colours_are_six_hexadecimal_digits() {
    for color in [
        "",
        "red",
        "ff5630",
        "#f53",
        "#ff563",
        "#ff56300",
        "#ff5630aa",
        "#gg5630",
        "#ff563é",
    ] {
        assert_invalid(
            &inline_doc(AdfInline::text_with_marks(
                "x",
                [AdfMark::text_color(color)],
            )),
            "textColor",
            "color",
        );
        assert_invalid(
            &inline_doc(AdfInline::text_with_marks(
                "x",
                [AdfMark::background_color(color)],
            )),
            "backgroundColor",
            "color",
        );
        assert_invalid(
            &inline_doc(AdfInline::status(
                "x",
                AdfStatusColor::Hex(color.to_string()),
            )),
            "status",
            "color",
        );
    }
}

#[test]
fn a_code_mark_shares_its_run_with_a_link_and_nothing_else() {
    let run = |marks: Vec<AdfMark>| inline_doc(AdfInline::text_with_marks("x", marks));

    assert_eq!(
        run(vec![AdfMark::Code, AdfMark::link("https://example.test")]).validate(),
        Ok(())
    );
    for (mark, name) in [
        (AdfMark::Strong, "strong"),
        (AdfMark::Em, "em"),
        (AdfMark::Strike, "strike"),
        (AdfMark::Underline, "underline"),
        (AdfMark::text_color("#ff5630"), "textColor"),
        (AdfMark::background_color("#ff5630"), "backgroundColor"),
        (AdfMark::subscript(), "subsup"),
    ] {
        assert_eq!(
            error_of(&run(vec![AdfMark::Code, mark.clone()])),
            AdfValidationError::DisallowedMarkCombination {
                mark: name,
                path: "doc.content[0].content[0].marks[1]".to_string()
            }
        );
        assert_eq!(
            error_of(&run(vec![mark, AdfMark::Code])),
            AdfValidationError::DisallowedMarkCombination {
                mark: name,
                path: "doc.content[0].content[0].marks[0]".to_string()
            }
        );
    }
}

#[test]
fn every_formatting_mark_but_code_can_be_combined() {
    let document = inline_doc(AdfInline::text_with_marks(
        "x",
        [
            AdfMark::link("https://example.test"),
            AdfMark::Strong,
            AdfMark::Em,
            AdfMark::Strike,
            AdfMark::Underline,
            AdfMark::text_color("#ff5630"),
            AdfMark::background_color("#fff0b3"),
            AdfMark::superscript(),
        ],
    ));
    assert_eq!(document.validate(), Ok(()));
}

/// Every place in `value` that is a JSON object, as a JSON pointer.
fn object_pointers(value: &Value, at: &str, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            found.push(at.to_string());
            for (key, child) in map {
                object_pointers(child, &format!("{at}/{key}"), found);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                object_pointers(child, &format!("{at}/{index}"), found);
            }
        }
        _ => {}
    }
}

/// Finds one of a node's [`AdfExtraKeys`] maps.
type MapOf<T> = fn(&mut T) -> &mut AdfExtraKeys;

/// Asserts that a key planted in each of `maps` is refused.
///
/// The maps are public fields, so each could be used to write a second `type` or
/// `attrs` over the node's own. Every key planted here is one the node has a
/// field for.
#[track_caller]
fn assert_reserved<T: Clone>(node: &T, wrap: fn(T) -> AdfDocument, maps: &[(MapOf<T>, &str)]) {
    assert_eq!(
        wrap(node.clone()).validate(),
        Ok(()),
        "the fixture is valid"
    );
    for (map_of, key) in maps {
        let mut node = node.clone();
        map_of(&mut node).insert((*key).to_string(), json!("forged"));
        match error_of(&wrap(node)) {
            AdfValidationError::ReservedExtraKey { key: found, .. } => assert_eq!(found, *key),
            other => panic!("planting `{key}` gave {other:?}"),
        }
    }
}

#[test]
fn a_reserved_key_on_a_table_is_refused() {
    let table = AdfTable {
        attrs: Some(AdfTableAttrs::default()),
        ..AdfTable::new([AdfTableRow::text(["x"])])
    };
    assert_reserved(
        &table,
        doc,
        &[
            (|table| &mut table.other, "attrs"),
            (
                |table| &mut table.attrs.get_or_insert_default().other,
                "displayMode",
            ),
            (|table| &mut table.content[0].other, "content"),
        ],
    );
    assert_reserved(
        &AdfTableCell::text("x").with_colspan(1),
        |cell| doc(AdfTable::new([AdfTableRow::new([cell])])),
        &[
            (|cell| &mut cell.other, "type"),
            (
                |cell| &mut cell.attrs.get_or_insert_default().other,
                "background",
            ),
        ],
    );
}

#[test]
fn a_reserved_key_on_a_panel_or_an_expand_is_refused() {
    assert_reserved(
        &AdfPanel::new(AdfPanelType::Info, [AdfBlock::rule()]),
        doc,
        &[
            (|panel| &mut panel.other, "attrs"),
            (|panel| &mut panel.attrs.other, "panelIconText"),
        ],
    );
    assert_reserved(
        &AdfExpand::new([AdfBlock::rule()]).with_title("x"),
        doc,
        &[
            (|expand| &mut expand.other, "content"),
            (
                |expand| &mut expand.attrs.get_or_insert_default().other,
                "title",
            ),
        ],
    );
    assert_reserved(
        &AdfNestedExpand::new([AdfBlock::rule()]),
        |expand| doc(AdfExpand::new([expand.into()])),
        &[
            (|expand| &mut expand.other, "attrs"),
            (|expand| &mut expand.attrs.other, "title"),
        ],
    );
}

#[test]
fn a_reserved_key_on_a_task_or_a_decision_is_refused() {
    assert_reserved(
        &AdfTaskList::new("t", [AdfTaskItem::text("a", "x")]),
        doc,
        &[
            (|list| &mut list.other, "type"),
            (|list| &mut list.attrs.other, "localId"),
        ],
    );
    assert_reserved(
        &AdfTaskItem::text("a", "x"),
        |item| doc(AdfTaskList::new("t", [item])),
        &[
            (|item| &mut item.other, "content"),
            (|item| &mut item.attrs.other, "state"),
        ],
    );
    assert_reserved(
        &AdfDecisionList::new("d", [AdfDecisionItem::text("a", "x")]),
        doc,
        &[
            (|list| &mut list.other, "type"),
            (|list| &mut list.attrs.other, "localId"),
            (|list| &mut list.content[0].other, "attrs"),
            (|list| &mut list.content[0].attrs.other, "state"),
        ],
    );
}

#[test]
fn a_reserved_key_on_media_is_refused() {
    assert_reserved(
        &AdfMediaSingle::new(AdfMediaLayout::Center, AdfMedia::file("a", "c")),
        doc,
        &[
            (|single| &mut single.other, "content"),
            (
                |single| &mut single.attrs.as_mut().expect("has attrs").other,
                "widthType",
            ),
        ],
    );
    assert_reserved(
        &AdfCaption::new([]),
        |caption| {
            let mut single = AdfMediaSingle::new(AdfMediaLayout::Center, AdfMedia::file("a", "c"));
            single.content.push(AdfMediaSingleChild::Caption(caption));
            doc(single)
        },
        &[(|caption| &mut caption.other, "type")],
    );
    assert_reserved(
        &AdfMediaGroup::new([AdfMedia::file("a", "c")]),
        doc,
        &[
            (|group| &mut group.other, "content"),
            (|group| &mut group.content[0].other, "attrs"),
            (|group| &mut group.content[0].attrs.other, "url"),
        ],
    );
}

#[test]
fn a_reserved_key_on_an_inline_node_or_a_card_is_refused() {
    assert_reserved(
        &AdfMention::new("1"),
        inline_doc,
        &[
            (|mention| &mut mention.other, "type"),
            (|mention| &mut mention.attrs.other, "text"),
        ],
    );
    assert_reserved(
        &AdfEmoji::new(":x:"),
        inline_doc,
        &[
            (|emoji| &mut emoji.other, "attrs"),
            (|emoji| &mut emoji.attrs.other, "shortName"),
        ],
    );
    assert_reserved(
        &AdfDate::from_millis(0),
        inline_doc,
        &[
            (|date| &mut date.other, "type"),
            (|date| &mut date.attrs.other, "timestamp"),
        ],
    );
    assert_reserved(
        &AdfStatus::new("x", AdfStatusColor::Red),
        inline_doc,
        &[
            (|status| &mut status.other, "type"),
            (|status| &mut status.attrs.other, "color"),
        ],
    );
    assert_reserved(
        &AdfInlineCard::new("https://example.test"),
        inline_doc,
        &[
            (|card| &mut card.other, "type"),
            (|card| &mut card.attrs.other, "url"),
        ],
    );
    let block_card: [(MapOf<AdfBlockCard>, &str); 2] = [
        (|card| &mut card.other, "type"),
        (|card| &mut card.attrs.other, "url"),
    ];
    let mut card = AdfBlockCard::new("https://example.test");
    assert_reserved(&card, doc, &block_card);
    // A search result takes a different path through the check.
    let datasource = json!({"id": "x", "parameters": {}, "views": [{"type": "table"}]});
    card.attrs
        .other
        .insert("datasource".to_string(), datasource);
    assert_reserved(&card, doc, &block_card);
}

#[test]
fn a_reserved_key_on_a_mark_is_refused() {
    fn run(mark: AdfMark) -> AdfDocument {
        inline_doc(AdfInline::text_with_marks("x", [mark]))
    }
    let color: [(MapOf<AdfColorMark>, &str); 2] = [
        (|mark| &mut mark.other, "type"),
        (|mark| &mut mark.attrs.other, "color"),
    ];
    let mark = AdfColorMark::new("#ff5630");
    assert_reserved(&mark, |mark| run(AdfMark::TextColor(mark)), &color);
    assert_reserved(&mark, |mark| run(AdfMark::BackgroundColor(mark)), &color);
    assert_reserved(
        &AdfSubsup::new(AdfSubsupType::Subscript),
        |mark| run(AdfMark::Subsup(mark)),
        &[
            (|mark| &mut mark.other, "attrs"),
            (|mark| &mut mark.attrs.other, "type"),
        ],
    );
}

#[test]
fn no_error_repeats_a_value_from_the_document() {
    // Bounded logging, for the rules added with these nodes: an error names a
    // place, a node type and an attribute, never what the caller put there.
    let secret = "s3cr3t-token-value";
    let mut date = AdfDate::from_millis(0);
    date.attrs.timestamp = secret.to_string();
    for document in [
        inline_doc(date),
        inline_doc(AdfInline::status(
            "x",
            AdfStatusColor::Hex(secret.to_string()),
        )),
        inline_doc(AdfInline::text_with_marks(
            "x",
            [AdfMark::text_color(secret)],
        )),
    ] {
        let message = error_of(&document).to_string();
        assert!(!message.contains(secret), "error leaked a value: {message}");
        assert!(message.contains("doc.content[0].content[0]"));
    }
}

#[test]
fn a_null_anywhere_in_a_typed_node_is_never_lost() {
    // The general form of the "kept raw" rule. Put a `null` under every name the
    // struct-backed nodes model, in every object of every fixture, and check that
    // nothing is dropped. An `Option` field reads a `null` as absent, which is how
    // one would go missing.
    let modelled = [
        "attrs",
        "marks",
        "content",
        "layout",
        "width",
        "displayMode",
        "colspan",
        "colwidth",
        "background",
        "panelIcon",
        "panelColor",
        "title",
        "widthType",
        "id",
        "collection",
        "url",
        "alt",
        "height",
        "text",
    ];
    for fixture in blocks_with_extra_keys() {
        let mut pointers = Vec::new();
        object_pointers(&fixture, "", &mut pointers);
        for pointer in pointers {
            for key in modelled {
                let mut wire = fixture.clone();
                let object = wire
                    .pointer_mut(&pointer)
                    .and_then(Value::as_object_mut)
                    .expect("the pointer names an object");
                object.insert(key.to_string(), Value::Null);

                let block: AdfBlock = serde_json::from_value(wire.clone()).expect("parses");
                assert_eq!(serde_json::to_value(&block).expect("serializes"), wire);
            }
        }
    }
}
