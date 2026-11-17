use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryArchitecture {
    X86_64,
    X86,
    Arm64,
    Arm32,
    Riscv64,
    Wasm32,
    Unknown,
}

impl BinaryArchitecture {
    pub fn pointer_width_bits(&self) -> usize {
        match self {
            Self::X86_64 | Self::Arm64 | Self::Riscv64 => 64,
            Self::X86 | Self::Arm32 | Self::Wasm32 => 32,
            Self::Unknown => 0,
        }
    }

    pub fn is_64_bit(&self) -> bool {
        self.pointer_width_bits() == 64
    }
}
