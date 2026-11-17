/// Format a byte slice into standard 16-byte aligned canonical hex dump string.
pub fn format_hexdump_line(offset: usize, chunk: &[u8]) -> String {
    let mut hex_part = String::new();
    let mut ascii_part = String::new();

    for i in 0..16 {
        if i < chunk.len() {
            hex_part.push_str(&format!("{:02x} ", chunk[i]));
            let c = chunk[i];
            if (32..=126).contains(&c) {
                ascii_part.push(c as char);
            } else {
                ascii_part.push('.');
            }
        } else {
            hex_part.push_str("   ");
        }
    }

    format!("{:08x}:  {} |{}|", offset, hex_part, ascii_part)
}
