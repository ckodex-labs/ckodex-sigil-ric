//! Pure SHA-384 hash-chained and RFC 9162 Merkle-accumulated JSONL evidence sink (`P0-07`).

use crate::error::{Result, SigilError};
use crate::signing::hex_digest;
use crate::sink::EvidenceSink;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use std::io::{BufRead as _, BufReader, Read, Write};

const GENESIS_PREV_HASH: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// One hash-chained and Merkle-rooted line in a [`ChainedEvidenceSink`] stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainedEvidenceRecord {
    pub seq: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub merkle_root: String,
    pub payload: serde_json::Value,
}

/// Verification summary for a complete [`ChainedEvidenceSink`] stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainVerificationSummary {
    pub count: u64,
    pub head_hash: String,
    pub merkle_root: String,
}

#[derive(Clone, Default)]
struct MerkleAccumulator {
    peaks: Vec<(u32, [u8; 48])>,
}

impl MerkleAccumulator {
    fn push_leaf(&mut self, entry_hash: &[u8; 48]) -> [u8; 48] {
        let mut height = 0u32;
        let mut node = hash_leaf(entry_hash);
        while let Some(&(top_h, top_hash)) = self.peaks.last() {
            if top_h != height {
                break;
            }
            self.peaks.pop();
            node = hash_node(&top_hash, &node);
            height = height.saturating_add(1);
        }
        self.peaks.push((height, node));
        self.root()
    }

    fn root(&self) -> [u8; 48] {
        let mut iter = self.peaks.iter().rev();
        let Some((_, mut acc)) = iter.next().copied() else {
            return hash_empty();
        };
        for &(_, left) in iter {
            acc = hash_node(&left, &acc);
        }
        acc
    }
}

fn hash_empty() -> [u8; 48] {
    Sha384::digest([]).into()
}

fn hash_leaf(entry_hash: &[u8; 48]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update([0x00]);
    h.update(entry_hash);
    h.finalize().into()
}

fn hash_node(left: &[u8; 48], right: &[u8; 48]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn compute_entry_hash(seq: u64, prev_hash: &str, payload: &serde_json::Value) -> Result<[u8; 48]> {
    let payload_bytes = serde_json::to_vec(payload)?;
    let mut h = Sha384::new();
    h.update(b"SIGIL_CHAIN_ENTRY_V1\0");
    h.update(seq.to_be_bytes());
    h.update(prev_hash.as_bytes());
    h.update([0x00]);
    h.update(&payload_bytes);
    Ok(h.finalize().into())
}

struct ChainState {
    next_seq: u64,
    head_hash: String,
    merkle: MerkleAccumulator,
}

impl Default for ChainState {
    fn default() -> Self {
        Self {
            next_seq: 0,
            head_hash: GENESIS_PREV_HASH.to_string(),
            merkle: MerkleAccumulator::default(),
        }
    }
}

fn verify_and_collect_state<R: Read>(existing: R) -> Result<ChainState> {
    let mut state = ChainState::default();
    let mut reader = BufReader::new(existing);
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        if !line.ends_with('\n') {
            return Err(SigilError::Schema(format!(
                "evidence chain record {} is truncated without trailing newline",
                state.next_seq
            )));
        }
        verify_one_line(line.trim_end_matches(['\r', '\n']), &mut state)?;
    }
    Ok(state)
}

fn verify_one_line(raw: &str, state: &mut ChainState) -> Result<()> {
    let rec: ChainedEvidenceRecord = serde_json::from_str(raw)
        .map_err(|e| SigilError::Schema(format!("corrupt evidence chain entry: {e}")))?;
    if rec.seq != state.next_seq {
        return Err(SigilError::Schema(format!(
            "evidence chain sequence mismatch: expected {}, got {}",
            state.next_seq, rec.seq
        )));
    }
    if rec.prev_hash != state.head_hash {
        return Err(SigilError::Schema(format!(
            "evidence chain prev_hash mismatch at seq {}",
            rec.seq
        )));
    }
    let expected_entry = compute_entry_hash(rec.seq, &rec.prev_hash, &rec.payload)?;
    let expected_entry_hex = hex_digest(&expected_entry);
    if rec.entry_hash != expected_entry_hex {
        return Err(SigilError::Schema(format!(
            "evidence chain entry_hash mismatch at seq {}",
            rec.seq
        )));
    }
    let expected_root = hex_digest(&state.merkle.push_leaf(&expected_entry));
    if rec.merkle_root != expected_root {
        return Err(SigilError::Schema(format!(
            "evidence chain merkle_root mismatch at seq {}",
            rec.seq
        )));
    }
    state.next_seq = state.next_seq.saturating_add(1);
    state.head_hash = expected_entry_hex;
    Ok(())
}

/// Fail-closed SHA-384 chained and RFC 9162 Merkle-rooted evidence sink over any [`Write`].
pub struct ChainedEvidenceSink<W: Write> {
    writer: W,
    state: ChainState,
}

impl<W: Write> ChainedEvidenceSink<W> {
    /// Start a new chained sink from the genesis state.
    #[must_use]
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            state: ChainState::default(),
        }
    }

    /// Verify any existing records in `existing` (failing closed on tamper/truncation)
    /// and resume appending to `writer`.
    ///
    /// # Errors
    /// Returns [`SigilError`] on chain tampering, truncation, or read error.
    pub fn resume<R: Read>(existing: R, writer: W) -> Result<Self> {
        let state = verify_and_collect_state(existing)?;
        Ok(Self { writer, state })
    }

    /// Current Merkle root digest (hex SHA-384).
    #[must_use]
    pub fn merkle_root(&self) -> String {
        hex_digest(&self.state.merkle.root())
    }

    /// Current chain head entry hash (hex SHA-384).
    #[must_use]
    pub fn head_hash(&self) -> &str {
        &self.state.head_hash
    }
}

impl<W: Write + Send, R: Serialize + ?Sized> EvidenceSink<R> for ChainedEvidenceSink<W> {
    fn record(&mut self, record: &R) -> Result<()> {
        let payload = serde_json::to_value(record)?;
        let seq = self.state.next_seq;
        let prev_hash = self.state.head_hash.clone();
        let entry_digest = compute_entry_hash(seq, &prev_hash, &payload)?;
        let entry_hash = hex_digest(&entry_digest);
        let mut next_merkle = self.state.merkle.clone();
        let merkle_root = hex_digest(&next_merkle.push_leaf(&entry_digest));
        let line_rec = ChainedEvidenceRecord {
            seq,
            prev_hash,
            entry_hash: entry_hash.clone(),
            merkle_root,
            payload,
        };
        serde_json::to_writer(&mut self.writer, &line_rec)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        self.state.next_seq = seq.saturating_add(1);
        self.state.head_hash = entry_hash;
        self.state.merkle = next_merkle;
        Ok(())
    }
}

/// Verify an entire SHA-384 chain and RFC 9162 Merkle accumulator stream.
///
/// # Errors
/// Returns [`SigilError`] if any record is tampered, missing, reordered, or truncated.
pub fn verify_evidence_chain<R: Read>(reader: R) -> Result<ChainVerificationSummary> {
    let state = verify_and_collect_state(reader)?;
    Ok(ChainVerificationSummary {
        count: state.next_seq,
        head_hash: state.head_hash,
        merkle_root: hex_digest(&state.merkle.root()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn chained_sink_appends_resumes_and_verifies_merkle_root() {
        let mut buf = Vec::new();
        let mut sink = ChainedEvidenceSink::new(&mut buf);
        sink.record(&serde_json::json!({"event": "e0"}))
            .expect("r0");
        sink.record(&serde_json::json!({"event": "e1"}))
            .expect("r1");
        let root_after_two = sink.merkle_root();

        let existing = buf.clone();
        let mut resumed =
            ChainedEvidenceSink::resume(Cursor::new(&existing), &mut buf).expect("resume");
        resumed
            .record(&serde_json::json!({"event": "e2"}))
            .expect("r2");
        let expected_root = resumed.merkle_root();

        let summary = verify_evidence_chain(Cursor::new(&buf)).expect("verify");
        assert_eq!(summary.count, 3);
        assert_eq!(summary.merkle_root, expected_root);
        assert_ne!(summary.merkle_root, root_after_two);
    }

    #[test]
    fn chained_sink_detects_bitflip_deletion_reorder_and_truncation() {
        let mut buf = Vec::new();
        let mut sink = ChainedEvidenceSink::new(&mut buf);
        for i in 0..3 {
            sink.record(&serde_json::json!({"idx": i})).expect("rec");
        }
        let orig = String::from_utf8(buf).expect("utf8");
        let lines: Vec<&str> = orig.lines().collect();
        assert_eq!(lines.len(), 3);

        // 1. Payload bit-flip
        let flipped = orig.replacen("\"idx\":1", "\"idx\":9", 1);
        assert!(verify_evidence_chain(Cursor::new(flipped.as_bytes())).is_err());

        // 2. Delete middle record
        let deleted = format!("{}\n{}\n", lines[0], lines[2]);
        assert!(verify_evidence_chain(Cursor::new(deleted.as_bytes())).is_err());

        // 3. Reorder adjacent records
        let reordered = format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]);
        assert!(verify_evidence_chain(Cursor::new(reordered.as_bytes())).is_err());

        // 4. Truncated trailing partial line (no newline / partial JSON)
        let truncated = format!("{orig}{{\"seq\":3");
        assert!(verify_evidence_chain(Cursor::new(truncated.as_bytes())).is_err());
        let mut out = Vec::new();
        assert!(ChainedEvidenceSink::resume(Cursor::new(truncated.as_bytes()), &mut out).is_err());
    }
}
