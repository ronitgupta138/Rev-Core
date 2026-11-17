use rev_core::analysis::rop_matcher::scan_simple_rop_gadgets;

#[test]
fn test_scan_rop_gadgets() {
    let binary = vec![0x90, 0x5f, 0xc3, 0x00, 0x90, 0xc3];
    let gadgets = scan_simple_rop_gadgets(&binary);

    assert_eq!(gadgets.len(), 2);
    assert_eq!(gadgets[0].mnemonic, "pop rdi; ret");
    assert_eq!(gadgets[0].offset, 1);
    assert_eq!(gadgets[1].mnemonic, "nop; ret");
    assert_eq!(gadgets[1].offset, 4);
}
