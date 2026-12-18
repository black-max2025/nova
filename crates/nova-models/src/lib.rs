//! Bounded GGUF header parser and model metadata (MDL-001..006, SECURITY: model files are untrusted).
//!
//! Only the header/metadata/tensor-info section is read; weights are never loaded here. Every length
//! is bounded and the total number of bytes consumed from the header is capped, so a malicious file
//! cannot cause huge allocations or unbounded loops.

use nova_hw::{ModelDims, GIB};
use nova_types::{ErrorCode, NovaError, NovaResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

const MAX_KV: u64 = 100_000;
const MAX_TENSORS: u64 = 200_000;
const MAX_KEY: u64 = 1024;
const MAX_STRING_KEEP: u64 = 256 * 1024; // chat templates can be long; others are small
const MAX_HEADER_BYTES: u64 = 256 * 1024 * 1024; // tokenizer vocab arrays are large but bounded
const MAX_DIMS: u32 = 8;
const MAX_ARRAY_DEPTH: u32 = 2;

fn bad(key: &str) -> NovaError {
    NovaError::new(ErrorCode::E_VALIDATION, key)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ModelInfo {
    pub file_size: u64,
    pub gguf_version: u32,
    pub architecture: String,
    pub name: Option<String>,
    pub quant: Option<String>,
    pub ctx_train: Option<u32>,
    pub n_layer: Option<u32>,
    pub n_embd: Option<u32>,
    pub n_head: Option<u32>,
    pub n_head_kv: Option<u32>,
    pub tensor_count: u64,
    /// Sum of tensor element counts (parameter count).
    pub params: u64,
    pub chat_template: Option<String>,
}

impl ModelInfo {
    /// Dimensions for RAM estimation; None if the metadata needed is missing.
    pub fn dims(&self) -> Option<ModelDims> {
        let n_head = self.n_head?;
        Some(ModelDims {
            weights_bytes: self.file_size,
            n_layer: self.n_layer?,
            n_head,
            n_head_kv: self.n_head_kv.unwrap_or(n_head),
            n_embd: self.n_embd?,
            ctx_train: self.ctx_train.unwrap_or(2048),
        })
    }
    pub fn size_gib(&self) -> f64 {
        self.file_size as f64 / GIB
    }
}

struct Rd<R: Read + Seek> {
    r: R,
    used: u64,
    /// Real file length: the header can never claim more bytes than the file holds.
    limit: u64,
}

impl<R: Read + Seek> Rd<R> {
    fn take(&mut self, n: u64) -> NovaResult<()> {
        self.used = self
            .used
            .checked_add(n)
            .ok_or_else(|| bad("gguf.too_large"))?;
        if self.used > MAX_HEADER_BYTES {
            return Err(bad("gguf.header_too_large"));
        }
        if self.used > self.limit {
            return Err(bad("gguf.truncated"));
        }
        Ok(())
    }
    fn bytes<const N: usize>(&mut self) -> NovaResult<[u8; N]> {
        self.take(N as u64)?;
        let mut b = [0u8; N];
        self.r
            .read_exact(&mut b)
            .map_err(|_| bad("gguf.truncated"))?;
        Ok(b)
    }
    fn u8(&mut self) -> NovaResult<u8> {
        Ok(self.bytes::<1>()?[0])
    }
    fn u32(&mut self) -> NovaResult<u32> {
        Ok(u32::from_le_bytes(self.bytes()?))
    }
    fn u64(&mut self) -> NovaResult<u64> {
        Ok(u64::from_le_bytes(self.bytes()?))
    }
    fn string(&mut self, max: u64) -> NovaResult<String> {
        let len = self.u64()?;
        if len > max {
            return Err(bad("gguf.string_too_long"));
        }
        self.take(len)?;
        let mut buf = vec![0u8; len as usize];
        self.r
            .read_exact(&mut buf)
            .map_err(|_| bad("gguf.truncated"))?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
    fn skip(&mut self, n: u64) -> NovaResult<()> {
        self.take(n)?;
        self.r
            .seek(SeekFrom::Current(n as i64))
            .map_err(|_| bad("gguf.truncated"))?;
        Ok(())
    }
}

#[derive(Debug)]
enum Val {
    U(u64),
    S(String),
    Other,
}

fn scalar_size(t: u32) -> Option<u64> {
    Some(match t {
        0 | 1 | 7 => 1,
        2 | 3 => 2,
        4..=6 => 4,
        10..=12 => 8,
        _ => return None,
    })
}

fn read_value<R: Read + Seek>(
    rd: &mut Rd<R>,
    t: u32,
    depth: u32,
    keep_str: bool,
) -> NovaResult<Val> {
    match t {
        4 => Ok(Val::U(rd.u32()? as u64)),
        10 => Ok(Val::U(rd.u64()?)),
        0 | 1 | 2 | 3 | 5 | 6 | 7 | 11 | 12 => {
            let n = scalar_size(t).ok_or_else(|| bad("gguf.bad_type"))?;
            let v = match n {
                1 => rd.u8()? as u64,
                2 => u16::from_le_bytes(rd.bytes()?) as u64,
                4 => u32::from_le_bytes(rd.bytes()?) as u64,
                _ => rd.u64()?,
            };
            Ok(if t == 5 || t == 11 {
                Val::U(v)
            } else {
                Val::Other
            })
        }
        8 => {
            if keep_str {
                Ok(Val::S(rd.string(MAX_STRING_KEEP)?))
            } else {
                let len = rd.u64()?;
                rd.skip(len)?; // bounded by MAX_HEADER_BYTES via take()
                Ok(Val::Other)
            }
        }
        9 => {
            if depth >= MAX_ARRAY_DEPTH {
                return Err(bad("gguf.array_depth"));
            }
            let et = rd.u32()?;
            let n = rd.u64()?;
            if n > 50_000_000 {
                return Err(bad("gguf.array_too_long"));
            }
            if let Some(sz) = scalar_size(et) {
                rd.skip(n.checked_mul(sz).ok_or_else(|| bad("gguf.too_large"))?)?;
            } else {
                for _ in 0..n {
                    read_value(rd, et, depth + 1, false)?;
                }
            }
            Ok(Val::Other)
        }
        _ => Err(bad("gguf.bad_type")),
    }
}

pub fn quant_name(file_type: u32) -> Option<&'static str> {
    Some(match file_type {
        0 => "F32",
        1 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        7 => "Q8_0",
        8 => "Q5_0",
        9 => "Q5_1",
        10 => "Q2_K",
        11 => "Q3_K_S",
        12 => "Q3_K_M",
        13 => "Q3_K_L",
        14 => "Q4_K_S",
        15 => "Q4_K_M",
        16 => "Q5_K_S",
        17 => "Q5_K_M",
        18 => "Q6_K",
        19 => "IQ2_XXS",
        20 => "IQ2_XS",
        21 => "Q2_K_S",
        22 => "IQ3_XS",
        23 => "IQ3_XXS",
        24 => "IQ1_S",
        25 => "IQ4_NL",
        26 => "IQ3_S",
        27 => "IQ3_M",
        28 => "IQ2_S",
        29 => "IQ2_M",
        30 => "IQ4_XS",
        31 => "IQ1_M",
        32 => "BF16",
        _ => return None,
    })
}

/// Parse and validate a GGUF file header. Rejects anything that is not a well-formed GGUF v2/v3 file.
pub fn inspect(path: &Path) -> NovaResult<ModelInfo> {
    let is_gguf_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("gguf"));
    if !is_gguf_ext {
        return Err(bad("model.not_gguf_extension"));
    }
    let f = File::open(path)
        .map_err(|_| NovaError::new(ErrorCode::E_NOT_FOUND, "model.cannot_open"))?;
    let file_size = f.metadata().map_err(|_| bad("model.cannot_stat"))?.len();
    if file_size < 24 {
        return Err(bad("gguf.too_small"));
    }
    let mut rd = Rd {
        r: BufReader::new(f),
        used: 0,
        limit: file_size,
    };
    if &rd.bytes::<4>()? != b"GGUF" {
        return Err(bad("gguf.bad_magic"));
    }
    let version = rd.u32()?;
    if !(2..=3).contains(&version) {
        return Err(bad("gguf.unsupported_version"));
    }
    let tensor_count = rd.u64()?;
    let kv_count = rd.u64()?;
    if tensor_count > MAX_TENSORS || kv_count > MAX_KV {
        return Err(bad("gguf.counts_unreasonable"));
    }
    let mut info = ModelInfo {
        file_size,
        gguf_version: version,
        tensor_count,
        ..Default::default()
    };
    let mut file_type: Option<u32> = None;
    let (mut ctx, mut layers, mut embd, mut heads, mut heads_kv) = (None, None, None, None, None);
    for _ in 0..kv_count {
        let key = rd.string(MAX_KEY)?;
        let t = rd.u32()?;
        let keep = matches!(
            key.as_str(),
            "general.architecture" | "general.name" | "tokenizer.chat_template"
        );
        let v = read_value(&mut rd, t, 0, keep)?;
        match (key.as_str(), v) {
            ("general.architecture", Val::S(s)) => info.architecture = s,
            ("general.name", Val::S(s)) => info.name = Some(s),
            ("tokenizer.chat_template", Val::S(s)) => info.chat_template = Some(s),
            ("general.file_type", Val::U(n)) => file_type = Some(n as u32),
            (k, Val::U(n)) if k.ends_with(".context_length") => ctx = ctx.or(Some(n as u32)),
            (k, Val::U(n)) if k.ends_with(".block_count") => layers = layers.or(Some(n as u32)),
            (k, Val::U(n)) if k.ends_with(".embedding_length") => embd = embd.or(Some(n as u32)),
            (k, Val::U(n)) if k.ends_with(".attention.head_count") => {
                heads = heads.or(Some(n as u32))
            }
            (k, Val::U(n)) if k.ends_with(".attention.head_count_kv") => {
                heads_kv = heads_kv.or(Some(n as u32))
            }
            _ => {}
        }
    }
    if info.architecture.is_empty() {
        return Err(bad("gguf.missing_architecture"));
    }
    info.quant = file_type.and_then(quant_name).map(str::to_string);
    info.ctx_train = ctx;
    info.n_layer = layers;
    info.n_embd = embd;
    info.n_head = heads;
    info.n_head_kv = heads_kv;
    // Tensor infos → parameter count; also checks structural sanity.
    let mut params: u64 = 0;
    for _ in 0..tensor_count {
        let _name = rd.string(MAX_KEY)?;
        let nd = rd.u32()?;
        if nd == 0 || nd > MAX_DIMS {
            return Err(bad("gguf.bad_tensor_dims"));
        }
        let mut n: u64 = 1;
        for _ in 0..nd {
            n = n
                .checked_mul(rd.u64()?)
                .ok_or_else(|| bad("gguf.tensor_overflow"))?;
        }
        let _ty = rd.u32()?;
        let _off = rd.u64()?;
        params = params.saturating_add(n);
    }
    info.params = params;
    Ok(info)
}

/// Streaming SHA-256 for integrity display and duplicate detection (MDL-002).
pub fn sha256_file(path: &Path) -> NovaResult<String> {
    let mut f = File::open(path)
        .map_err(|_| NovaError::new(ErrorCode::E_NOT_FOUND, "model.cannot_open"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| NovaError::new(ErrorCode::E_INTERNAL, "model.read_failed"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// MDL-004 compatibility label from estimated need vs budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fit {
    Comfortable,
    Tight,
    /// Over the conservative estimate, but loading is still attempted.
    Risky,
    TooLarge,
}

pub fn fit(need: u64, budget: u64) -> Fit {
    if need as f64 <= 0.80 * budget as f64 {
        Fit::Comfortable
    } else if need <= budget {
        Fit::Tight
    } else {
        Fit::TooLarge
    }
}

/// Synthetic GGUF builder for tests (feature `testutil`, never enabled in release builds).
#[cfg(any(test, feature = "testutil"))]
pub mod testutil {
    pub enum V<'a> {
        U32(u32),
        Str(&'a str),
        ArrStr(Vec<&'a str>),
    }
    pub fn s(out: &mut Vec<u8>, v: &str) {
        out.extend((v.len() as u64).to_le_bytes());
        out.extend(v.as_bytes());
    }
    pub fn gguf(kvs: &[(&str, V)], tensors: &[(&str, &[u64])]) -> Vec<u8> {
        let mut o = b"GGUF".to_vec();
        o.extend(3u32.to_le_bytes());
        o.extend((tensors.len() as u64).to_le_bytes());
        o.extend((kvs.len() as u64).to_le_bytes());
        for (k, v) in kvs {
            s(&mut o, k);
            match v {
                V::U32(n) => {
                    o.extend(4u32.to_le_bytes());
                    o.extend(n.to_le_bytes())
                }
                V::Str(t) => {
                    o.extend(8u32.to_le_bytes());
                    s(&mut o, t)
                }
                V::ArrStr(a) => {
                    o.extend(9u32.to_le_bytes());
                    o.extend(8u32.to_le_bytes());
                    o.extend((a.len() as u64).to_le_bytes());
                    for t in a {
                        s(&mut o, t)
                    }
                }
            }
        }
        for (name, dims) in tensors {
            s(&mut o, name);
            o.extend((dims.len() as u32).to_le_bytes());
            for d in *dims {
                o.extend(d.to_le_bytes());
            }
            o.extend(0u32.to_le_bytes());
            o.extend(0u64.to_le_bytes());
        }
        o.extend(vec![0u8; 64]); // pretend tensor data
        o
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    fn write(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = dir.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    fn sample() -> Vec<u8> {
        gguf(
            &[
                ("general.architecture", V::Str("llama")),
                ("general.name", V::Str("Tiny Test")),
                ("general.file_type", V::U32(15)),
                ("llama.context_length", V::U32(4096)),
                ("llama.block_count", V::U32(22)),
                ("llama.embedding_length", V::U32(2048)),
                ("llama.attention.head_count", V::U32(32)),
                ("llama.attention.head_count_kv", V::U32(4)),
                ("tokenizer.chat_template", V::Str("{{ messages }}")),
                ("tokenizer.ggml.tokens", V::ArrStr(vec!["a", "b", "c"])),
            ],
            &[
                ("tok_embd.weight", &[2048, 100]),
                ("blk.0.attn_q.weight", &[2048, 2048]),
            ],
        )
    }

    #[test]
    fn parses_metadata_quant_and_params() {
        let d = tempfile::tempdir().unwrap();
        let i = inspect(&write(&d, "m.gguf", &sample())).unwrap();
        assert_eq!(i.architecture, "llama");
        assert_eq!(i.name.as_deref(), Some("Tiny Test"));
        assert_eq!(i.quant.as_deref(), Some("Q4_K_M"));
        assert_eq!(
            (i.ctx_train, i.n_layer, i.n_embd, i.n_head, i.n_head_kv),
            (Some(4096), Some(22), Some(2048), Some(32), Some(4))
        );
        assert_eq!(i.params, 2048 * 100 + 2048 * 2048);
        assert_eq!(i.chat_template.as_deref(), Some("{{ messages }}"));
        let dims = i.dims().unwrap();
        assert_eq!(dims.n_head_kv, 4);
    }

    #[test]
    fn rejects_wrong_extension_magic_version_and_truncation() {
        let d = tempfile::tempdir().unwrap();
        assert!(inspect(&write(&d, "m.bin", &sample())).is_err());
        let mut b = sample();
        b[0] = b'X';
        assert_eq!(
            inspect(&write(&d, "a.gguf", &b)).unwrap_err().message_key,
            "gguf.bad_magic"
        );
        let mut b = sample();
        b[4] = 9;
        assert_eq!(
            inspect(&write(&d, "b.gguf", &b)).unwrap_err().message_key,
            "gguf.unsupported_version"
        );
        let b = sample();
        assert!(inspect(&write(&d, "c.gguf", &b[..60])).is_err());
        assert!(inspect(&write(&d, "e.gguf", b"")).is_err());
        assert_eq!(
            inspect(&d.path().join("missing.gguf")).unwrap_err().code,
            ErrorCode::E_NOT_FOUND
        );
    }

    // Hostile-input corpus: none may panic, allocate unboundedly, or hang.
    #[test]
    fn malicious_headers_are_rejected_quickly() {
        let d = tempfile::tempdir().unwrap();
        // huge kv_count
        let mut b = b"GGUF".to_vec();
        b.extend(3u32.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend(u64::MAX.to_le_bytes());
        b.extend(vec![0u8; 64]);
        assert_eq!(
            inspect(&write(&d, "h1.gguf", &b)).unwrap_err().message_key,
            "gguf.counts_unreasonable"
        );
        // string length of 2^63
        let mut b = b"GGUF".to_vec();
        b.extend(3u32.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend(1u64.to_le_bytes());
        b.extend((1u64 << 63).to_le_bytes());
        b.extend(vec![0u8; 64]);
        assert!(inspect(&write(&d, "h2.gguf", &b)).is_err());
        // giant array of scalars: skip is bounded by header budget / file size
        let mut b = b"GGUF".to_vec();
        b.extend(3u32.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend(1u64.to_le_bytes());
        s(&mut b, "x");
        b.extend(9u32.to_le_bytes());
        b.extend(4u32.to_le_bytes());
        b.extend(40_000_000u64.to_le_bytes()); // 160 MB skip inside a 100-byte file
        b.extend(vec![0u8; 64]);
        assert_eq!(
            inspect(&write(&d, "h3.gguf", &b)).unwrap_err().message_key,
            "gguf.truncated",
            "a 160 MB array claim inside a ~100 byte file must be rejected"
        );
        // nested arrays beyond depth
        let mut b = b"GGUF".to_vec();
        b.extend(3u32.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend(1u64.to_le_bytes());
        s(&mut b, "x");
        for _ in 0..5 {
            b.extend(9u32.to_le_bytes());
            b.extend(9u32.to_le_bytes());
            b.extend(1u64.to_le_bytes());
        }
        b.extend(vec![0u8; 64]);
        assert!(inspect(&write(&d, "h4.gguf", &b)).is_err());
        // tensor dims overflow
        let mut o = gguf(
            &[("general.architecture", V::Str("llama"))],
            &[("t", &[u64::MAX, 2])],
        );
        o.truncate(o.len());
        assert_eq!(
            inspect(&write(&d, "h5.gguf", &o)).unwrap_err().message_key,
            "gguf.tensor_overflow"
        );
        // missing architecture
        let o = gguf(&[("general.name", V::Str("n"))], &[]);
        assert_eq!(
            inspect(&write(&d, "h6.gguf", &o)).unwrap_err().message_key,
            "gguf.missing_architecture"
        );
    }

    #[test]
    fn sha256_known_vector() {
        let d = tempfile::tempdir().unwrap();
        let p = write(&d, "a.gguf", b"abc");
        assert_eq!(
            sha256_file(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn fit_labels() {
        assert_eq!(fit(70, 100), Fit::Comfortable);
        assert_eq!(fit(90, 100), Fit::Tight);
        assert_eq!(fit(101, 100), Fit::TooLarge);
    }

    #[test]
    fn quant_table_spot_checks() {
        assert_eq!(quant_name(15), Some("Q4_K_M"));
        assert_eq!(quant_name(7), Some("Q8_0"));
        assert_eq!(quant_name(999), None);
    }
}
