use rev_core::cli::hexdump::format_hexdump_line;

#[test]
fn test_hexdump_line_format() {
    let bytes = b"HELLO WORLD 1234";
    let line = format_hexdump_line(0, bytes);

    assert!(line.starts_with("00000000:  48 45 4c 4c 4f"));
    assert!(line.contains("|HELLO WORLD 1234|"));
}
