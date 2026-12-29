//! The check that keeps a typed read from costing a document anything.

use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Reads a node, and refuses it unless writing it back gives the same JSON.
///
/// A `table`, a `panel` or a `mention` used to be kept as raw JSON, so
/// everything inside one came back exactly as it arrived. Typed nodes hold
/// paragraphs and marks, and those have a few documented normalizations: an
/// empty `content` array is dropped, and so are the `attrs` of a `hardBreak`. An
/// attribute sent as `null` would disappear as well.
///
/// So each of these nodes is read, written back in memory and compared. When the
/// two differ the read fails here, serde falls through to the enum's `Unknown`
/// variant, and the node is kept as raw JSON after all. Modelling a node can
/// therefore never lose anything that not modelling it would have kept.
pub(super) fn lossless<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Serialize,
{
    let original = Value::deserialize(deserializer)?;
    let node = T::deserialize(&original).map_err(D::Error::custom)?;
    let written = serde_json::to_value(&node).map_err(D::Error::custom)?;
    if written == original {
        Ok(node)
    } else {
        Err(D::Error::custom(
            "typed form of the node would drop part of it",
        ))
    }
}
