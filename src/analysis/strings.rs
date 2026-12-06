//! Printable ASCII string extraction for binary analysis.

/// A contiguous printable ASCII string discovered at a byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedString {
    pub offset: usize,
    pub value: String,
}

/// Extracts contiguous printable ASCII sequences of at least `min_len` bytes.
pub fn extract_ascii_strings(bytes: &[u8], min_len: usize) -> Vec<ExtractedString> {
    let threshold = min_len.max(1);
    let mut results = Vec::new();
    let mut start: Option<usize> = None;

    for (idx, &b) in bytes.iter().enumerate() {
        let is_printable = matches!(b, 0x20..=0x7E);
        if is_printable {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            if idx - s >= threshold {
                if let Ok(text) = std::str::from_utf8(&bytes[s..idx]) {
                    results.push(ExtractedString {
                        offset: s,
                        value: text.to_string(),
                    });
                }
            }
        }
    }

    if let Some(s) = start {
        if bytes.len() - s >= threshold {
            if let Ok(text) = std::str::from_utf8(&bytes[s..]) {
                results.push(ExtractedString {
                    offset: s,
                    value: text.to_string(),
                });
            }
        }
    }

    results
}
