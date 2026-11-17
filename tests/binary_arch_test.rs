use rev_core::domain::arch::BinaryArchitecture;

#[test]
fn test_pointer_widths() {
    assert_eq!(BinaryArchitecture::X86_64.pointer_width_bits(), 64);
    assert!(BinaryArchitecture::X86_64.is_64_bit());

    assert_eq!(BinaryArchitecture::X86.pointer_width_bits(), 32);
    assert!(!BinaryArchitecture::X86.is_64_bit());

    assert_eq!(BinaryArchitecture::Arm64.pointer_width_bits(), 64);
    assert_eq!(BinaryArchitecture::Unknown.pointer_width_bits(), 0);
}
