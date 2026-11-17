use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopGadget {
    pub offset: usize,
    pub mnemonic: String,
    pub bytes: Vec<u8>,
}

/// Simple pattern scanner looking for x86_64 ret instructions (0xc3) preceded by pop or nop.
pub fn scan_simple_rop_gadgets(binary: &[u8]) -> Vec<RopGadget> {
    let mut gadgets = Vec::new();
    if binary.len() < 2 {
        return gadgets;
    }
    for i in 1..binary.len() {
        if binary[i] == 0xc3 {
            let prev = binary[i - 1];
            let mnemonic = match prev {
                0x5f => Some("pop rdi; ret"),
                0x5e => Some("pop rsi; ret"),
                0x58 => Some("pop rax; ret"),
                0x5b => Some("pop rbx; ret"),
                0x90 => Some("nop; ret"),
                _ => None,
            };
            if let Some(m) = mnemonic {
                gadgets.push(RopGadget {
                    offset: i - 1,
                    mnemonic: m.to_string(),
                    bytes: vec![prev, 0xc3],
                });
            }
        }
    }
    gadgets
}
