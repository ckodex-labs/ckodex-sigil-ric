use crate::{
    tokenizer_ffi::ZigTokenizerError,
    vocab::{EncodedToken, SpecialTokenMode, Vocab},
};
use rayon::prelude::*;

#[derive(Clone, Debug)]
pub struct TokenizerActor {
    vocab: Vocab,
}

impl TokenizerActor {
    pub fn new(vocab: Vocab) -> Self {
        Self { vocab }
    }

    pub fn vocab(&self) -> &Vocab {
        &self.vocab
    }

    pub fn encode_batch<T: AsRef<str> + Sync>(
        &self,
        texts: &[T],
    ) -> Result<Vec<Vec<EncodedToken>>, ZigTokenizerError> {
        texts
            .par_iter()
            .map(|text| self.vocab.try_encode(text.as_ref()))
            .collect::<Vec<Result<_, _>>>()
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
    }

    pub fn encode_batch_with_specials<T: AsRef<str> + Sync>(
        &self,
        texts: &[T],
        mode: SpecialTokenMode,
    ) -> Result<Vec<Vec<EncodedToken>>, ZigTokenizerError> {
        texts
            .par_iter()
            .map(|text| {
                self.vocab
                    .try_encode_with_specials(text.as_ref(), mode.clone())
            })
            .collect::<Vec<Result<_, _>>>()
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
    }

    pub fn decode_batch(&self, batches: &[Vec<u32>]) -> Result<Vec<String>, ZigTokenizerError> {
        batches
            .par_iter()
            .map(|ids| self.vocab.try_decode(ids))
            .collect::<Vec<Result<_, _>>>()
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rayon::ThreadPoolBuilder;

    fn run_in_pool<R: Send>(threads: usize, op: impl FnOnce() -> R + Send) -> R {
        ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("rayon pool")
            .install(op)
    }

    fn first_error_index<T: Sync, E: Send + Sync>(
        items: &[T],
        op: impl Fn(usize, &T) -> Result<(), E> + Sync,
    ) -> Option<usize> {
        items
            .par_iter()
            .enumerate()
            .map(|(idx, item)| op(idx, item).map_err(|_| idx))
            .collect::<Vec<Result<(), usize>>>()
            .into_iter()
            .collect::<Result<Vec<()>, usize>>()
            .err()
    }

    #[test]
    fn batch_outputs_and_lowest_error_index_match_across_thread_pools() {
        let actor = TokenizerActor::new(Vocab::tiktoken("cl100k_base"));
        let ok_texts = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"];
        let single_enc = run_in_pool(1, || actor.encode_batch(&ok_texts)).expect("1-thread encode");
        let multi_enc = run_in_pool(8, || actor.encode_batch(&ok_texts)).expect("8-thread encode");
        assert_eq!(single_enc, multi_enc);

        let special_texts = ["a <|endoftext|> b", "plain", "c <|endofprompt|> d"];
        let single_spec = run_in_pool(1, || {
            actor.encode_batch_with_specials(&special_texts, SpecialTokenMode::AllowAll)
        })
        .expect("1-thread specials");
        let multi_spec = run_in_pool(8, || {
            actor.encode_batch_with_specials(&special_texts, SpecialTokenMode::AllowAll)
        })
        .expect("8-thread specials");
        assert_eq!(single_spec, multi_spec);

        let id_batches: Vec<Vec<u32>> = single_enc
            .iter()
            .map(|tokens| tokens.iter().map(|t| t.token_id).collect())
            .collect();
        let single_dec = run_in_pool(1, || actor.decode_batch(&id_batches)).expect("1-thread dec");
        let multi_dec = run_in_pool(8, || actor.decode_batch(&id_batches)).expect("8-thread dec");
        assert_eq!(single_dec, multi_dec);
    }

    #[test]
    fn lowest_error_index_deterministically_wins_across_pool_sizes() {
        let actor = TokenizerActor::new(Vocab::tiktoken("cl100k_base"));
        let heavy_ok = "hello world ".repeat(512);
        let encode_cases = [
            heavy_ok.as_str(),
            "first <|endoftext|>",
            "second <|endofprompt|>",
        ];
        for _ in 0..8 {
            let err_1 = run_in_pool(1, || actor.encode_batch(&encode_cases)).unwrap_err();
            let err_8 = run_in_pool(8, || actor.encode_batch(&encode_cases)).unwrap_err();
            assert_eq!(err_1, err_8);
            assert_eq!(
                run_in_pool(1, || first_error_index(&encode_cases, |_, s| actor
                    .vocab()
                    .try_encode(s)
                    .map(|_| ()))),
                Some(1)
            );
            assert_eq!(
                run_in_pool(8, || first_error_index(&encode_cases, |_, s| actor
                    .vocab()
                    .try_encode(s)
                    .map(|_| ()))),
                Some(1)
            );
        }

        let decode_cases = vec![vec![15339u32; 256], vec![u32::MAX - 1], vec![u32::MAX]];
        for _ in 0..8 {
            let dec_1 = run_in_pool(1, || actor.decode_batch(&decode_cases)).unwrap_err();
            let dec_8 = run_in_pool(8, || actor.decode_batch(&decode_cases)).unwrap_err();
            assert_eq!(dec_1, dec_8);
            assert_eq!(
                run_in_pool(8, || first_error_index(&decode_cases, |_, ids| actor
                    .vocab()
                    .try_decode(ids)
                    .map(|_| ()))),
                Some(1)
            );
        }
    }
}
