use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionProtection {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl SectionProtection {
    pub fn new(read: bool, write: bool, execute: bool) -> Self {
        Self { read, write, execute }
    }

    /// Check if section violates W^X (Write XOR Execute) security posture.
    pub fn is_wx_violation(&self) -> bool {
        self.write && self.execute
    }
}
