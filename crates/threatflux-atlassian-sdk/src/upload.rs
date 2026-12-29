//! A file to upload.

use std::fmt;
use std::path::Path;

use reqwest::multipart;

use crate::error::{AtlassianError, Result};

/// A file to upload, with its content in memory.
///
/// Debug output gives its name and size, not its content.
#[derive(Clone, PartialEq, Eq)]
pub struct UploadFile {
    name: String,
    content: Vec<u8>,
}

impl fmt::Debug for UploadFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UploadFile")
            .field("name", &self.name)
            .field("bytes", &self.content.len())
            .finish()
    }
}

impl UploadFile {
    /// A file with this name and content.
    pub fn new(name: impl Into<String>, content: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            content: content.into(),
        }
    }

    /// Reads the file at `path`, and names the upload after it.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the path has no file name that is valid
    /// UTF-8, and [`AtlassianError::Io`] if the file cannot be read.
    pub async fn read(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| AtlassianError::validation("Attachment path has no valid file name"))?;
        Ok(Self::new(name, tokio::fs::read(path).await?))
    }

    /// The file as a part of a multipart form.
    pub(crate) fn into_part(self) -> multipart::Part {
        multipart::Part::bytes(self.content).file_name(self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::UploadFile;

    #[test]
    fn debug_output_leaves_the_content_out() {
        let file = UploadFile::new("notes.txt", "secret");
        assert_eq!(
            format!("{file:?}"),
            r#"UploadFile { name: "notes.txt", bytes: 6 }"#
        );
    }
}
