//! The one XML walk both list parsers share: namespace prefixes are dropped
//! (`D:href`, `d:href` and `href` are one element), text is unescaped, and
//! each element is reported when it closes with its path and direct text.

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::error::RemoteError;

/// The deepest element nesting a response may use.
const MAX_DEPTH: usize = 32;

/// Calls `on_close(path, text)` as each element closes; `path` ends with the
/// element's own local name and `text` is its exact direct text, untrimmed
/// (a continuation token may carry whitespace); parsers trim the fields
/// that tolerate it.
pub(crate) fn walk(
    xml: &str,
    mut on_close: impl FnMut(&[String], &str) -> Result<(), RemoteError>,
) -> Result<(), RemoteError> {
    let mut reader = Reader::from_str(xml);
    let mut path: Vec<String> = Vec::new();
    let mut texts: Vec<String> = Vec::new();
    loop {
        let event = reader
            .read_event()
            .map_err(|e| RemoteError::Protocol(format!("XML: {e}")))?;
        match event {
            Event::Start(start) => {
                if path.len() >= MAX_DEPTH {
                    return Err(RemoteError::Protocol("XML nested too deeply".into()));
                }
                path.push(start.local_name().as_ref().to_owned());
                texts.push(String::new());
            }
            Event::Empty(start) => {
                path.push(start.local_name().as_ref().to_owned());
                on_close(&path, "")?;
                path.pop();
            }
            Event::End(end) => {
                if path.last().map(String::as_str) != Some(end.local_name().as_ref()) {
                    return Err(RemoteError::Protocol("mismatched XML end tag".into()));
                }
                let text = texts.pop().unwrap_or_default();
                on_close(&path, &text)?;
                path.pop();
            }
            Event::Text(text) => {
                if let Some(buf) = texts.last_mut() {
                    buf.push_str(&text.xml10_content());
                }
            }
            Event::CData(data) => {
                if let Some(buf) = texts.last_mut() {
                    buf.push_str(&data);
                }
            }
            Event::GeneralRef(reference) => {
                let ch = match reference
                    .resolve_char_ref()
                    .map_err(|e| RemoteError::Protocol(format!("XML: {e}")))?
                {
                    Some(ch) => ch,
                    None => match &*reference {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "quot" => '"',
                        "apos" => '\'',
                        other => {
                            return Err(RemoteError::Protocol(format!(
                                "unknown XML entity &{other};"
                            )));
                        }
                    },
                };
                if let Some(buf) = texts.last_mut() {
                    buf.push(ch);
                }
            }
            Event::Eof => break,
            // A document type can declare entities that expand to arbitrary
            // content (billion laughs, external entities): a listing never
            // needs one, so refuse it rather than ignore it.
            Event::DocType(_) => {
                return Err(RemoteError::Protocol(
                    "XML document types are refused".into(),
                ));
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
        }
    }
    if !path.is_empty() {
        return Err(RemoteError::Protocol("truncated XML".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walked(xml: &str) -> Result<Vec<(String, String)>, RemoteError> {
        let mut out = Vec::new();
        walk(xml, |path, text| {
            out.push((path.join("/"), text.to_owned()));
            Ok(())
        })?;
        Ok(out)
    }

    /// A listing has no use for a document type, and one can declare
    /// entities that expand without bound: it is refused, not skipped.
    #[test]
    fn a_document_type_is_refused() {
        for xml in [
            r#"<?xml version="1.0"?><!DOCTYPE a><a>ok</a>"#,
            r#"<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><a>&lol2;</a>"#,
        ] {
            assert!(
                matches!(
                    walk(xml, |_, _| Ok(())),
                    Err(RemoteError::Protocol(ref reason)) if reason.contains("document type")
                ),
                "{xml}"
            );
        }
    }

    #[test]
    fn namespaces_drop_and_text_unescapes() {
        let fields = walked(
            r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:href>/a%20b</D:href><n>1 &amp; 2</n></D:multistatus>"#,
        )
        .unwrap();
        assert!(fields.contains(&("multistatus/href".into(), "/a%20b".into())));
        assert!(fields.contains(&("multistatus/n".into(), "1 & 2".into())));
    }
}
