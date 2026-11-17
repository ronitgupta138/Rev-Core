use rev_core::analysis::binary_crc::compute_binary_crc32;

#[test]
fn test_crc32_computation() {
    let data = b"REV_CORE_TEST_PAYLOAD";
    let crc1 = compute_binary_crc32(data);
    let crc2 = compute_binary_crc32(data);

    assert_ne!(crc1, 0);
    assert_eq!(crc1, crc2);

    let tampered = b"REV_CORE_TEST_PAYLOAE";
    assert_ne!(crc1, compute_binary_crc32(tampered));
}
