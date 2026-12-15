//! The UI files compiled into the executable; the table itself is written by
//! `build.rs` from `web/public` and `web/dist`.

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

/// The bytes and content type served for a URL path.
pub fn get(path: &str) -> Option<(&'static str, &'static [u8])> {
    ASSETS
        .iter()
        .find(|(url, _, _)| *url == path)
        .map(|(_, mime, body)| (*mime, *body))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `index.html` asks for exactly these three, so a build that lost one of
    /// them would answer the page with a 404 and an empty document.
    #[test]
    fn the_document_and_the_scripts_it_loads_are_embedded() {
        for path in ["/", "/assets/styles.css", "/assets/main.js"] {
            assert!(
                get(path).is_some(),
                "{path} is missing from the asset table"
            );
        }
        assert!(get("/assets/nothing.js").is_none());
    }
}
