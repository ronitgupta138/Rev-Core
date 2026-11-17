use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSymbol {
    pub address: u64,
    pub size: u64,
    pub raw_name: String,
    pub demangled_name: Option<String>,
}

impl FunctionSymbol {
    pub fn display_name(&self) -> &str {
        self.demangled_name.as_deref().unwrap_or(&self.raw_name)
    }
}
