//! Reading what a paging link says.

use url::Url;

/// The cursor in a link to the next page.
///
/// Atlassian writes the link as an absolute URL in one reply and as a path in
/// another. Only its query matters here, so the host is never looked at and never
/// called.
pub fn cursor_in_link(link: &str) -> Option<String> {
    let url = Url::parse("https://localhost/").ok()?.join(link).ok()?;
    url.query_pairs()
        .find(|(name, value)| name == "cursor" && !value.is_empty())
        .map(|(_, value)| value.into_owned())
}

#[cfg(test)]
mod tests {
    use super::cursor_in_link;

    #[test]
    fn the_cursor_is_read_from_a_path_and_from_a_url() {
        for (link, cursor) in [
            (
                "/wiki/api/v2/pages?limit=5&cursor=eyJpZCI6IjEifQ%3D%3D",
                Some("eyJpZCI6IjEifQ=="),
            ),
            (
                "https://your-domain.atlassian.net/rest/api/search?cql=type=page&cursor=raNDoM",
                Some("raNDoM"),
            ),
            ("/wiki/api/v2/pages?limit=5", None),
            ("/wiki/api/v2/pages?cursor=", None),
            ("", None),
        ] {
            assert_eq!(cursor_in_link(link).as_deref(), cursor, "{link}");
        }
    }
}
