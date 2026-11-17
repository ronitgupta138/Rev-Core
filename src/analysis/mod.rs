pub mod crypto;
pub mod entropy;
pub mod hardening;

pub use crypto::{scan_crypto_constants, CryptoFinding};
pub use entropy::{analyze_entropy, calculate_entropy, EntropyReport};
pub use hardening::{audit_hardening, HardeningAuditReport, InsecureFunctionFinding, RiskLevel};
pub mod rop_matcher;
pub use rop_matcher::scan_simple_rop_gadgets;
pub mod block_entropy;
pub use block_entropy::compute_block_entropy;
pub mod section_protection;
pub use section_protection::SectionProtection;
