use crate::tokenizer_ffi::{ZigTokenSpan, ZigTokenizer, ZigTokenizerError, tokenizer_for_name};
use crate::types::{BoundaryContext, ByteRange, Provenance, TaintedGrapheme, TrustLevel};
use crate::vocab::tables::{
    contains_disallowed_special, next_allowed_special, regex_for_encoding,
    special_tokens_for_encoding,
};
use crate::vocab::{EncodedToken, MaterializationContext, SpecialTokenMode, Vocab};
use fancy_regex::Regex;
use rayon::prelude::*;
use std::sync::{Arc, OnceLock};

impl<'a> MaterializationContext<'a> {
    fn plain(text: &'a str, base_offset: usize) -> Self {
        Self {
            text,
            base_offset,
            provenance: Provenance::Unknown,
            trust_level: TrustLevel::Untrusted,
            normalized: false,
            boundary: false,
        }
    }
}

fn normalized_cluster_spans(graphemes: &[TaintedGrapheme]) -> Vec<(usize, usize)> {
    let mut cursor = 0usize;
    let mut spans = Vec::with_capacity(graphemes.len());
    for g in graphemes {
        let end = cursor + g.grapheme.text.len();
        spans.push((cursor, end));
        cursor = end;
    }
    spans
}

fn update_token_from_slice(token: &mut EncodedToken, slice: &[TaintedGrapheme]) {
    if slice.is_empty() {
        return;
    }
    let first_prov = slice[0].provenance;
    let mut range = slice[0].grapheme.byte_range;
    let mut min_trust = slice[0].trust_level;
    let mut prov = first_prov;
    let mut normalized = false;
    let mut boundary = false;
    for g in slice {
        range = range.union(g.grapheme.byte_range);
        if g.trust_level < min_trust {
            min_trust = g.trust_level;
            prov = g.provenance;
        }
        normalized |= g.grapheme.normalized;
        boundary |= g.provenance != first_prov
            || matches!(
                g.boundary_context,
                BoundaryContext::Start | BoundaryContext::End | BoundaryContext::CrossBoundary
            );
    }
    token.byte_range = range;
    token.provenance = prov;
    token.trust_level = min_trust;
    token.normalized = normalized;
    token.boundary = boundary;
}

/// Token spans were computed in NORMALIZED cluster space offset by `base_offset`.
/// Sweep overlapping graphemes in O(T + G) to remap ranges onto raw input bytes
/// (including across stripped gaps, INV-007 / RIC-R-2) and clamp provenance,
/// trust, normalization, and boundary flags per token.
fn attribute_and_remap_tokens(
    tokens: &mut [EncodedToken],
    graphemes: &[TaintedGrapheme],
    base_offset: usize,
) {
    let spans = normalized_cluster_spans(graphemes);
    let mut start_idx = 0usize;
    for token in tokens {
        let rel_start = token.byte_range.start.saturating_sub(base_offset);
        let rel_end = token.byte_range.end.saturating_sub(base_offset);
        while start_idx < spans.len() && spans[start_idx].1 <= rel_start {
            start_idx += 1;
        }
        let mut end_idx = start_idx;
        while end_idx < spans.len() && spans[end_idx].0 < rel_end {
            end_idx += 1;
        }
        update_token_from_slice(token, &graphemes[start_idx..end_idx]);
    }
}

impl Vocab {
    pub fn tiktoken(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            unknown_token_id: 0,
            cached_tokenizer: Arc::new(OnceLock::new()),
        }
    }

    /// Resolve the encoding eagerly so a bad name errors instead of
    /// panicking later at encode time.
    pub fn validate(&self) -> Result<(), ZigTokenizerError> {
        self.tokenizer().map(|_| ())
    }

    pub fn try_token_id(&self, text: &str) -> Result<u32, ZigTokenizerError> {
        let tokenizer = self.tokenizer()?;
        tokenizer.encode_single_token(text)
    }

    pub fn token_id(&self, text: &str) -> u32 {
        self.try_token_id(text).unwrap_or_else(|err| {
            panic!("failed to encode single token with {}: {err:?}", self.name)
        })
    }

    pub fn try_encode_text(&self, text: &str) -> Result<Vec<EncodedToken>, ZigTokenizerError> {
        let tokenizer = self.tokenizer()?;
        let regex = regex_for_encoding(&self.name)?;
        self.encode_regex_text_with(MaterializationContext::plain(text, 0), &tokenizer, regex)
    }

    pub fn encode_text(&self, text: &str) -> Vec<EncodedToken> {
        self.try_encode_text(text)
            .unwrap_or_else(|err| panic!("failed to encode text with {}: {err:?}", self.name))
    }

    pub fn try_encode(&self, text: &str) -> Result<Vec<EncodedToken>, ZigTokenizerError> {
        self.try_encode_with_specials(text, SpecialTokenMode::default())
    }

    pub fn encode(&self, text: &str) -> Vec<EncodedToken> {
        self.try_encode(text)
            .unwrap_or_else(|err| panic!("failed to encode with {}: {err:?}", self.name))
    }

    pub fn try_encode_with_specials(
        &self,
        text: &str,
        mode: SpecialTokenMode,
    ) -> Result<Vec<EncodedToken>, ZigTokenizerError> {
        let tokenizer = self.tokenizer()?;
        let regex = regex_for_encoding(&self.name)?;
        let specials = special_tokens_for_encoding(&self.name);
        self.encode_with_specials_using(text, &mode, &tokenizer, regex, specials)
    }

    pub fn encode_with_specials(&self, text: &str, mode: SpecialTokenMode) -> Vec<EncodedToken> {
        self.try_encode_with_specials(text, mode)
            .unwrap_or_else(|err| panic!("failed to encode with {}: {err:?}", self.name))
    }

    pub fn try_decode_bytes(&self, ids: &[u32]) -> Result<Vec<u8>, ZigTokenizerError> {
        self.tokenizer()?.decode_bytes(ids)
    }

    pub fn decode_bytes(&self, ids: &[u32]) -> Vec<u8> {
        self.try_decode_bytes(ids)
            .unwrap_or_else(|err| panic!("failed to decode bytes with {}: {err:?}", self.name))
    }

    pub fn try_decode(&self, ids: &[u32]) -> Result<String, ZigTokenizerError> {
        let bytes = self.try_decode_bytes(ids)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn decode(&self, ids: &[u32]) -> String {
        self.try_decode(ids)
            .unwrap_or_else(|err| panic!("failed to decode text with {}: {err:?}", self.name))
    }

    pub fn try_encode_graphemes(
        &self,
        graphemes: &[TaintedGrapheme],
    ) -> Result<Vec<EncodedToken>, ZigTokenizerError> {
        if graphemes.is_empty() {
            return Ok(Vec::new());
        }

        let tokenizer = self.tokenizer()?;
        let regex = regex_for_encoding(&self.name)?;
        let text = graphemes
            .iter()
            .map(|g| g.grapheme.text.as_str())
            .collect::<String>();
        let first = &graphemes[0];
        let boundary = matches!(
            first.boundary_context,
            BoundaryContext::Start | BoundaryContext::End | BoundaryContext::CrossBoundary
        );
        let base_offset = first.grapheme.byte_range.start;
        let ctx = MaterializationContext {
            text: &text,
            base_offset,
            provenance: first.provenance,
            trust_level: first.trust_level,
            normalized: graphemes.iter().any(|g| g.grapheme.normalized),
            boundary,
        };
        let mut tokens = self.encode_regex_text_with(ctx, &tokenizer, regex)?;

        // Annotations must trace to raw input and carry per-token trust/provenance (INV-007 / RIC-R-2).
        attribute_and_remap_tokens(&mut tokens, graphemes, base_offset);

        Ok(tokens)
    }

    pub fn encode_graphemes(&self, graphemes: &[TaintedGrapheme]) -> Vec<EncodedToken> {
        self.try_encode_graphemes(graphemes)
            .unwrap_or_else(|err| panic!("failed to encode graphemes with {}: {err:?}", self.name))
    }

    pub fn try_encode_batch<T: AsRef<str> + Sync>(
        &self,
        texts: &[T],
    ) -> Result<Vec<Vec<EncodedToken>>, ZigTokenizerError> {
        self.try_encode_batch_with_specials(texts, SpecialTokenMode::default())
    }

    pub fn encode_batch<T: AsRef<str> + Sync>(&self, texts: &[T]) -> Vec<Vec<EncodedToken>> {
        self.try_encode_batch(texts)
            .unwrap_or_else(|err| panic!("failed to encode batch with {}: {err:?}", self.name))
    }

    pub fn try_encode_batch_with_specials<T: AsRef<str> + Sync>(
        &self,
        texts: &[T],
        mode: SpecialTokenMode,
    ) -> Result<Vec<Vec<EncodedToken>>, ZigTokenizerError> {
        let tokenizer = self.tokenizer()?;
        let regex = regex_for_encoding(&self.name)?;
        let specials = special_tokens_for_encoding(&self.name);
        texts
            .par_iter()
            .map(|text| {
                self.encode_with_specials_using(text.as_ref(), &mode, &tokenizer, regex, specials)
            })
            .collect::<Vec<Result<_, _>>>()
            .into_iter()
            .collect()
    }

    pub fn encode_batch_with_specials<T: AsRef<str> + Sync>(
        &self,
        texts: &[T],
        mode: SpecialTokenMode,
    ) -> Vec<Vec<EncodedToken>> {
        self.try_encode_batch_with_specials(texts, mode)
            .unwrap_or_else(|err| panic!("failed to encode batch with {}: {err:?}", self.name))
    }

    pub fn try_decode_batch(&self, batches: &[Vec<u32>]) -> Result<Vec<String>, ZigTokenizerError> {
        let tokenizer = self.tokenizer()?;
        batches
            .par_iter()
            .map(|ids| {
                let bytes = tokenizer.decode_bytes(ids)?;
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            })
            .collect::<Vec<Result<_, _>>>()
            .into_iter()
            .collect()
    }

    pub fn decode_batch(&self, batches: &[Vec<u32>]) -> Vec<String> {
        self.try_decode_batch(batches)
            .unwrap_or_else(|err| panic!("failed to decode batch with {}: {err:?}", self.name))
    }

    fn encode_with_specials_using(
        &self,
        text: &str,
        mode: &SpecialTokenMode,
        tokenizer: &ZigTokenizer,
        regex: &Regex,
        specials: &[&str],
    ) -> Result<Vec<EncodedToken>, ZigTokenizerError> {
        if contains_disallowed_special(text, specials, mode) {
            return Err(ZigTokenizerError::InvalidInput);
        }

        let mut output = Vec::new();
        let mut cursor = 0usize;
        while cursor < text.len() {
            let Some((start, special)) = next_allowed_special(text, cursor, specials, mode) else {
                let ctx = MaterializationContext::plain(&text[cursor..], cursor);
                output.extend(self.encode_regex_text_with(ctx, tokenizer, regex)?);
                break;
            };
            if start > cursor {
                let ctx = MaterializationContext::plain(&text[cursor..start], cursor);
                output.extend(self.encode_regex_text_with(ctx, tokenizer, regex)?);
            }
            let token_id = tokenizer
                .special_token_id(special)?
                .ok_or(ZigTokenizerError::TokenNotFound)?;
            output.push(Self::special_encoded_token(token_id, special, start));
            cursor = start + special.len();
        }

        Ok(output)
    }

    fn special_encoded_token(token_id: u32, special: &str, start: usize) -> EncodedToken {
        EncodedToken {
            token_id,
            text: special.to_string(),
            byte_range: ByteRange::new(start, start + special.len()),
            provenance: Provenance::Unknown,
            trust_level: TrustLevel::Untrusted,
            normalized: false,
            boundary: false,
        }
    }

    fn encode_regex_text_with(
        &self,
        ctx: MaterializationContext<'_>,
        tokenizer: &ZigTokenizer,
        regex: &Regex,
    ) -> Result<Vec<EncodedToken>, ZigTokenizerError> {
        let mut output = Vec::new();
        for piece in regex.find_iter(ctx.text) {
            let piece = piece.map_err(|_| ZigTokenizerError::InvalidInput)?;
            let piece_text = &ctx.text[piece.start()..piece.end()];
            let spans = tokenizer.encode_piece(piece_text)?;
            output.extend(self.materialize_tokens(
                MaterializationContext {
                    text: piece_text,
                    base_offset: ctx.base_offset + piece.start(),
                    provenance: ctx.provenance,
                    trust_level: ctx.trust_level,
                    normalized: ctx.normalized,
                    boundary: ctx.boundary,
                },
                spans,
            ));
        }
        Ok(output)
    }

    fn materialize_tokens(
        &self,
        ctx: MaterializationContext<'_>,
        spans: Vec<ZigTokenSpan>,
    ) -> Vec<EncodedToken> {
        let bytes = ctx.text.as_bytes();
        spans
            .into_iter()
            .map(|span| {
                let token_bytes = bytes
                    .get(span.start..span.end)
                    .unwrap_or_else(|| panic!("token span out of bounds for {}", self.name));
                let token_text = String::from_utf8_lossy(token_bytes).into_owned();
                EncodedToken {
                    token_id: span.token_id,
                    text: token_text,
                    byte_range: ByteRange::new(
                        ctx.base_offset + span.start,
                        ctx.base_offset + span.end,
                    ),
                    provenance: ctx.provenance,
                    trust_level: ctx.trust_level,
                    normalized: ctx.normalized,
                    boundary: ctx.boundary,
                }
            })
            .collect()
    }

    pub(crate) fn tokenizer(&self) -> Result<Arc<ZigTokenizer>, ZigTokenizerError> {
        if let Some((cached_name, tok)) = self.cached_tokenizer.get() {
            if cached_name == &self.name {
                return Ok(Arc::clone(tok));
            }
            return tokenizer_for_name(&self.name);
        }

        let tok = tokenizer_for_name(&self.name)?;
        let (cached_name, cached_tok) = self
            .cached_tokenizer
            .get_or_init(|| (self.name.clone(), Arc::clone(&tok)));
        if cached_name == &self.name {
            Ok(Arc::clone(cached_tok))
        } else {
            Ok(tok)
        }
    }
}
