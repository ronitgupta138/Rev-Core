use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockEntropyEntry {
    pub block_index: usize,
    pub offset: usize,
    pub entropy: f64,
    pub is_packed: bool,
}

pub fn compute_block_entropy(data: &[u8], block_size: usize) -> Vec<BlockEntropyEntry> {
    if block_size == 0 {
        return Vec::new();
    }
    let mut entries = Vec::new();
    for (idx, chunk) in data.chunks(block_size).enumerate() {
        let ent = crate::analysis::calculate_entropy(chunk);
        entries.push(BlockEntropyEntry {
            block_index: idx,
            offset: idx * block_size,
            entropy: ent,
            is_packed: ent > 7.2,
        });
    }
    entries
}
