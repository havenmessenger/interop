//! MIMI content (draft-ietf-mimi-content) as a room's members write a text message: one rendered part of type
//! `text/plain;charset=utf-8` under a fresh salt, in the content-08 CBOR encoding a Détente fleet's members send.

use mimi_core::content::{
    from_content08_cbor, to_content08_cbor, Disposition, MimiContent, NestedPart, PartBody,
};

/// The content type of a text message's one part.
pub(crate) const TEXT_TYPE: &str = "text/plain;charset=utf-8";

/// `text` as MIMI content: one rendered text part, under `salt`.
pub(crate) fn encode(text: &str, salt: [u8; 16]) -> Result<Vec<u8>, String> {
    to_content08_cbor(&MimiContent {
        salt,
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Vec::new(),
        nested_part: NestedPart {
            disposition: Disposition::Render,
            language: String::new(),
            body: PartBody::Single {
                content_type: TEXT_TYPE.to_string(),
                content: text.as_bytes().to_vec(),
            },
        },
    })
    .map_err(|e| format!("{e:?}"))
}

/// What an application message says: the text of MIMI content whose one part is text, with that part's content type;
/// otherwise the bytes read as UTF-8, with no content type.
pub(crate) fn read(bytes: &[u8]) -> (String, Option<String>) {
    if let Ok(content) = from_content08_cbor(bytes) {
        if let PartBody::Single {
            content_type,
            content,
        } = content.nested_part.body
        {
            if content_type.starts_with("text/") {
                if let Ok(text) = String::from_utf8(content) {
                    return (text, Some(content_type));
                }
            }
        }
    }
    (String::from_utf8_lossy(bytes).into_owned(), None)
}
