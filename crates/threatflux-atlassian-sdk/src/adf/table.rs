//! `table` and the rows and cells inside it.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Number;

use super::node::{AdfBlock, AdfExtraKeys, AdfInline};

/// A `table`: rows of cells.
///
/// ```
/// use threatflux_atlassian_sdk::adf::{
///     AdfDocument, AdfTable, AdfTableCell, AdfTableLayout, AdfTableRow,
/// };
///
/// let table = AdfTable::new([
///     AdfTableRow::header_text(["Package", "Fixed in"]),
///     AdfTableRow::text(["openssl", "3.0.16"]),
///     AdfTableRow::new([AdfTableCell::text("No other package is affected").with_colspan(2)]),
/// ])
/// .with_layout(AdfTableLayout::Wide);
///
/// AdfDocument::new([table.into()]).validate()?;
/// # Ok::<(), threatflux_atlassian_sdk::adf::AdfValidationError>(())
/// ```
///
/// A table can sit at the top of a document or inside an `expand`. ADF does not
/// allow one inside a panel, a list item, a quotation or another table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfTable {
    /// How the table is laid out. Absent means Jira's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<AdfTableAttrs>,
    /// Rows, top to bottom. ADF requires at least one.
    pub content: Vec<AdfTableRow>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfTable {
    /// A table holding `rows`, laid out the way Jira does by default.
    pub fn new(rows: impl IntoIterator<Item = AdfTableRow>) -> Self {
        Self {
            attrs: None,
            content: rows.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }

    /// Sets how far across the page the table reaches.
    #[must_use]
    pub fn with_layout(mut self, layout: AdfTableLayout) -> Self {
        self.attrs.get_or_insert_default().layout = Some(layout);
        self
    }

    /// Sets whether columns shrink with the page or keep their widths.
    #[must_use]
    pub fn with_display_mode(mut self, display_mode: AdfTableDisplayMode) -> Self {
        self.attrs.get_or_insert_default().display_mode = Some(display_mode);
        self
    }

    /// Turns the automatic row-number column on or off.
    #[must_use]
    pub fn with_number_column(mut self, enabled: bool) -> Self {
        self.attrs.get_or_insert_default().is_number_column_enabled = Some(enabled);
        self
    }

    /// Sets the width of the whole table, in pixels.
    #[must_use]
    pub fn with_width(mut self, width: impl Into<Number>) -> Self {
        self.attrs.get_or_insert_default().width = Some(width.into());
        self
    }
}

/// `attrs` of a `table`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdfTableAttrs {
    /// Whether Jira shows a numbered first column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_number_column_enabled: Option<bool>,
    /// How far across the page the table reaches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<AdfTableLayout>,
    /// Width of the whole table, in pixels.
    ///
    /// A [`Number`] rather than an `f64` so `760` is written back as `760` and
    /// not as `760.0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<Number>,
    /// Whether columns shrink with the page or keep their widths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_mode: Option<AdfTableDisplayMode>,
    /// Attributes this crate does not model, such as `localId`, kept verbatim.
    /// See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

/// How far across the page a `table` reaches, and which side it leans to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum AdfTableLayout {
    /// `default` -- as wide as the text around it.
    Default,
    /// `wide` -- a little wider than the text around it.
    Wide,
    /// `full-width` -- the whole page.
    FullWidth,
    /// `center` -- centred, at the table's own width.
    Center,
    /// `align-start` -- at the start of the line, at the table's own width.
    AlignStart,
    /// `align-end` -- at the end of the line, at the table's own width.
    AlignEnd,
}

/// What a `table` does when the page is narrower than its columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum AdfTableDisplayMode {
    /// `default` -- columns shrink to fit.
    Default,
    /// `fixed` -- columns keep their widths and the table scrolls.
    Fixed,
}

/// The `type` discriminator of a table row.
///
/// Exists for the same reason as [`AdfListItemType`](super::AdfListItemType):
/// without it, any object inside a `table` would be written back as a `tableRow`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum AdfTableRowType {
    /// The literal `tableRow`.
    #[default]
    #[serde(rename = "tableRow")]
    TableRow,
}

/// A `tableRow`: the only legal child of a `table`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfTableRow {
    /// Always [`AdfTableRowType::TableRow`]. Serializes as `"type": "tableRow"`.
    #[serde(rename = "type")]
    pub node_type: AdfTableRowType,
    /// Cells, first column to last. A row whose columns are all covered by a
    /// `rowspan` from above has none.
    pub content: Vec<AdfTableCell>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfTableRow {
    /// A row holding `cells`.
    pub fn new(cells: impl IntoIterator<Item = AdfTableCell>) -> Self {
        Self {
            node_type: AdfTableRowType::TableRow,
            content: cells.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }

    /// A row of ordinary cells, one paragraph of text each.
    pub fn text<I, S>(cells: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new(cells.into_iter().map(AdfTableCell::text))
    }

    /// A row of heading cells, one paragraph of text each.
    pub fn header_text<I, S>(cells: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new(cells.into_iter().map(AdfTableCell::header_text))
    }
}

/// Whether a cell is an ordinary one or a heading.
///
/// ADF gives the two different node types and otherwise identical shapes, so one
/// [`AdfTableCell`] covers both and this field tells them apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum AdfTableCellType {
    /// `tableCell` -- an ordinary cell.
    #[default]
    TableCell,
    /// `tableHeader` -- a heading for its row or column.
    TableHeader,
}

/// A `tableCell` or a `tableHeader`: the legal children of a `tableRow`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfTableCell {
    /// Whether this is an ordinary cell or a heading.
    #[serde(rename = "type")]
    pub node_type: AdfTableCellType,
    /// Spans, column widths and background. Absent on a plain cell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<AdfTableCellAttrs>,
    /// Block children. ADF requires at least one, so an empty cell holds an
    /// empty paragraph.
    pub content: Vec<AdfBlock>,
    /// Keys this crate does not model, kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}

impl AdfTableCell {
    /// An ordinary cell holding `content`.
    pub fn new(content: impl IntoIterator<Item = AdfBlock>) -> Self {
        Self::of_type(AdfTableCellType::TableCell, content)
    }

    /// A heading cell holding `content`.
    pub fn header(content: impl IntoIterator<Item = AdfBlock>) -> Self {
        Self::of_type(AdfTableCellType::TableHeader, content)
    }

    /// An ordinary cell holding one paragraph of `text`.
    ///
    /// Empty `text` gives an empty paragraph, because ADF allows neither a cell
    /// with no children nor an empty `text` node.
    pub fn text(text: impl Into<String>) -> Self {
        Self::new([Self::paragraph(text.into())])
    }

    /// A heading cell holding one paragraph of `text`.
    ///
    /// Empty `text` is handled as in [`text`](Self::text).
    pub fn header_text(text: impl Into<String>) -> Self {
        Self::header([Self::paragraph(text.into())])
    }

    /// Makes the cell cover `colspan` columns.
    #[must_use]
    pub fn with_colspan(mut self, colspan: u32) -> Self {
        self.attrs.get_or_insert_default().colspan = Some(colspan);
        self
    }

    /// Makes the cell cover `rowspan` rows.
    #[must_use]
    pub fn with_rowspan(mut self, rowspan: u32) -> Self {
        self.attrs.get_or_insert_default().rowspan = Some(rowspan);
        self
    }

    /// Sets the pixel width of each column the cell covers, one number per
    /// column.
    #[must_use]
    pub fn with_colwidth<I, N>(mut self, colwidth: I) -> Self
    where
        I: IntoIterator<Item = N>,
        N: Into<Number>,
    {
        self.attrs.get_or_insert_default().colwidth =
            Some(colwidth.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the cell's background colour, such as `#deebff`.
    #[must_use]
    pub fn with_background(mut self, background: impl Into<String>) -> Self {
        self.attrs.get_or_insert_default().background = Some(background.into());
        self
    }

    fn of_type(node_type: AdfTableCellType, content: impl IntoIterator<Item = AdfBlock>) -> Self {
        Self {
            node_type,
            attrs: None,
            content: content.into_iter().collect(),
            other: AdfExtraKeys::new(),
        }
    }

    fn paragraph(text: String) -> AdfBlock {
        if text.is_empty() {
            AdfBlock::empty_paragraph()
        } else {
            AdfBlock::paragraph([AdfInline::text(text)])
        }
    }
}

/// `attrs` of a `tableCell` or a `tableHeader`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[non_exhaustive]
pub struct AdfTableCellAttrs {
    /// How many columns the cell covers. Absent means one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colspan: Option<u32>,
    /// How many rows the cell covers. Absent means one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rowspan: Option<u32>,
    /// Pixel width of each column the cell covers.
    ///
    /// [`Number`]s rather than `f64`s so `220` is written back as `220` and not
    /// as `220.0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colwidth: Option<Vec<Number>>,
    /// Background colour.
    ///
    /// Atlassian's schema accepts any string here, and Jira has stored several
    /// notations over the years, so the format is not checked. `#rrggbb` always
    /// works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<String>,
    /// Attributes this crate does not model, such as `localId` and `valign`,
    /// kept verbatim. See [`AdfExtraKeys`].
    #[serde(flatten)]
    pub other: AdfExtraKeys,
}
