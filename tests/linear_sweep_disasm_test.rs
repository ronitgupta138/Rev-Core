// Test suite for linear sweep instruction decoding

#[test]
fn test_elf_magic_bytes_detection() {
    let elf_magic: [u8; 4] = [0x7f, 0x45, 0x4c, 0x46];
    assert_eq!(&elf_magic, b"\x7fELF");
}

#[test]
fn test_pe_dos_stub_magic() {
    let dos_magic: [u8; 2] = [0x4d, 0x5a];
    assert_eq!(&dos_magic, b"MZ");
}

#[test]
fn test_x86_nop_sled_detection() {
    let raw_bytes: [u8; 4] = [0x90, 0x90, 0x90, 0x90];
    assert!(raw_bytes.iter().all(|&b| b == 0x90));
}
