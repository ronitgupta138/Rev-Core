use rev_core::analysis::extract_ascii_strings;

#[test]
fn extracts_null_terminated_ascii_strings_with_offsets() {
    let blob = b"\x00\x01hello\x00\xffab\x00world!\x00";
    let extracted = extract_ascii_strings(blob, 4);

    assert_eq!(extracted.len(), 2);
    assert_eq!(extracted[0].offset, 2);
    assert_eq!(extracted[0].value, "hello");
    assert_eq!(extracted[1].offset, 12);
    assert_eq!(extracted[1].value, "world!");
}

#[test]
fn handles_trailing_printable_sequence_without_null() {
    let blob = b"\x00\x02trailing";
    let extracted = extract_ascii_strings(blob, 4);
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].offset, 2);
    assert_eq!(extracted[0].value, "trailing");
}
