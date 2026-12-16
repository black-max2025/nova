//! Writes a tiny SYNTHETIC GGUF (valid header/metadata, no real weights) for installer smoke tests.
//! It is not a language model and must never be presented as one.
use nova_models::testutil::{gguf, V};
fn main() {
    let out = std::env::args().nth(1).expect("usage: mkgguf <out.gguf>");
    let bytes = gguf(
        &[
            ("general.architecture", V::Str("llama")),
            ("general.name", V::Str("SYNTHETIC test file (not a model)")),
            ("general.file_type", V::U32(15)),
            ("llama.context_length", V::U32(4096)),
            ("llama.block_count", V::U32(4)),
            ("llama.embedding_length", V::U32(256)),
            ("llama.attention.head_count", V::U32(8)),
            ("llama.attention.head_count_kv", V::U32(8)),
        ],
        &[("w", &[256, 16])],
    );
    std::fs::write(out, bytes).unwrap();
}
