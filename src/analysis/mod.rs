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
pub mod binary_crc;
pub use binary_crc::compute_binary_crc32;
pub mod strings;
pub use strings::{extract_ascii_strings, ExtractedString};
