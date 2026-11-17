use rev_core::analysis::block_entropy::compute_block_entropy;

#[test]
fn test_block_entropy_calculation() {
    let mut data = vec![0u8; 1024]; // Low entropy
    let entries = compute_block_entropy(&data, 512);

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].entropy, 0.0);
    assert!(!entries[0].is_packed);
}
