//! Which block may sit inside which, copied from Atlassian's published schema.

/// A node that holds blocks, and the blocks it may hold.
///
/// The lists are written out rather than derived from each other. Atlassian's
/// own are irregular -- a `blockCard` is legal in a `panel` and not in a
/// `nestedExpand`, a `blockquote` the other way round -- and a list that can be
/// compared with the schema line by line is easier to keep right than a rule
/// with exceptions.
#[derive(Debug)]
pub(super) struct Container {
    /// The container's ADF `type`.
    pub(super) name: &'static str,
    /// The ADF `type` of every child this crate models and ADF allows here.
    children: &'static [&'static str],
}

impl Container {
    /// Whether a block of type `child` is legal here.
    pub(super) fn allows(&self, child: &str) -> bool {
        self.children.contains(&child)
    }
}

/// The document root.
pub(super) const DOC: Container = Container {
    name: "doc",
    children: &[
        "paragraph",
        "heading",
        "bulletList",
        "orderedList",
        "taskList",
        "decisionList",
        "codeBlock",
        "blockquote",
        "rule",
        "panel",
        "table",
        "expand",
        "mediaSingle",
        "mediaGroup",
        "blockCard",
    ],
};

/// A `listItem`.
pub(super) const LIST_ITEM: Container = Container {
    name: "listItem",
    children: &[
        "paragraph",
        "bulletList",
        "orderedList",
        "taskList",
        "codeBlock",
        "mediaSingle",
    ],
};

/// A `blockquote`.
pub(super) const BLOCKQUOTE: Container = Container {
    name: "blockquote",
    children: &[
        "paragraph",
        "bulletList",
        "orderedList",
        "codeBlock",
        "mediaSingle",
        "mediaGroup",
    ],
};

/// What a `tableCell` and a `tableHeader` may both hold.
const CELL_CHILDREN: &[&str] = &[
    "paragraph",
    "heading",
    "bulletList",
    "orderedList",
    "taskList",
    "decisionList",
    "codeBlock",
    "blockquote",
    "rule",
    "panel",
    "nestedExpand",
    "mediaSingle",
    "mediaGroup",
    "blockCard",
];

/// A `tableCell`.
pub(super) const TABLE_CELL: Container = Container {
    name: "tableCell",
    children: CELL_CHILDREN,
};

/// A `tableHeader`.
pub(super) const TABLE_HEADER: Container = Container {
    name: "tableHeader",
    children: CELL_CHILDREN,
};

/// A `panel`.
pub(super) const PANEL: Container = Container {
    name: "panel",
    children: &[
        "paragraph",
        "heading",
        "bulletList",
        "orderedList",
        "taskList",
        "decisionList",
        "codeBlock",
        "rule",
        "mediaSingle",
        "mediaGroup",
        "blockCard",
    ],
};

/// An `expand`.
pub(super) const EXPAND: Container = Container {
    name: "expand",
    children: &[
        "paragraph",
        "heading",
        "bulletList",
        "orderedList",
        "taskList",
        "decisionList",
        "codeBlock",
        "blockquote",
        "rule",
        "panel",
        "table",
        "nestedExpand",
        "mediaSingle",
        "mediaGroup",
        "blockCard",
    ],
};

/// A `nestedExpand`.
pub(super) const NESTED_EXPAND: Container = Container {
    name: "nestedExpand",
    children: &[
        "paragraph",
        "heading",
        "bulletList",
        "orderedList",
        "taskList",
        "decisionList",
        "codeBlock",
        "blockquote",
        "rule",
        "panel",
        "mediaSingle",
        "mediaGroup",
    ],
};
