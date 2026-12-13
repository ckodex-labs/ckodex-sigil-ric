use crate::tokenizer_ffi::ZigTokenizerError;
use crate::vocab::SpecialTokenMode;
use fancy_regex::Regex;
use std::sync::OnceLock;

const GPT2_SPECIALS: &[&str] = &["<|endoftext|>"];
const P50K_EDIT_SPECIALS: &[&str] = &[
    "<|endoftext|>",
    "<|fim_prefix|>",
    "<|fim_middle|>",
    "<|fim_suffix|>",
];
const CL100K_SPECIALS: &[&str] = &[
    "<|endoftext|>",
    "<|fim_prefix|>",
    "<|fim_middle|>",
    "<|fim_suffix|>",
    "<|endofprompt|>",
];
const O200K_SPECIALS: &[&str] = &["<|endoftext|>", "<|endofprompt|>"];

pub(crate) fn regex_for_encoding(name: &str) -> Result<&'static Regex, ZigTokenizerError> {
    match name {
        "gpt2" | "r50k_base" | "p50k_base" | "p50k_edit" => Ok(r50k_regex()),
        "cl100k_base" => Ok(cl100k_regex()),
        "o200k_base" | "o200k_harmony" => Ok(o200k_regex()),
        _ => Err(ZigTokenizerError::UnknownEncoding),
    }
}

pub(crate) fn r50k_regex() -> &'static Regex {
    static REGEX: OnceLock<Regex> = OnceLock::new();
    REGEX.get_or_init(|| {
        Regex::new(
            r#"'(?:[sdmt]|ll|ve|re)| ?\p{L}++| ?\p{N}++| ?[^\s\p{L}\p{N}]++|\s++$|\s+(?!\S)|\s"#,
        )
        .expect("valid r50k regex")
    })
}

pub(crate) fn cl100k_regex() -> &'static Regex {
    static REGEX: OnceLock<Regex> = OnceLock::new();
    REGEX.get_or_init(|| {
        Regex::new(
            r#"(?i:'(?:[sdmt]|ll|ve|re)|[^\r\n\p{L}\p{N}]?+\p{L}++|\p{N}{1,3}+| ?[^\s\p{L}\p{N}]++[\r\n]*+|\s++$|\s*[\r\n]|\s+(?!\S)|\s)"#,
        )
        .expect("valid cl100k regex")
    })
}

pub(crate) fn o200k_regex() -> &'static Regex {
    static REGEX: OnceLock<Regex> = OnceLock::new();
    REGEX.get_or_init(|| {
        Regex::new(
            r#"([^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?|[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n/]*|\s*[\r\n]+|\s+(?!\S)|\s+)"#,
        )
        .expect("valid o200k regex")
    })
}

fn o200k_harmony_specials() -> &'static [&'static str] {
    static HARMONY_SPECIALS: OnceLock<Box<[&'static str]>> = OnceLock::new();
    HARMONY_SPECIALS.get_or_init(|| {
        let mut specials = vec![
            "<|startoftext|>",
            "<|endoftext|>",
            "<|reserved_200000|>",
            "<|reserved_200001|>",
            "<|return|>",
            "<|constrain|>",
            "<|reserved_200004|>",
            "<|channel|>",
            "<|start|>",
            "<|end|>",
            "<|message|>",
            "<|reserved_200009|>",
            "<|reserved_200010|>",
            "<|reserved_200011|>",
            "<|call|>",
        ];
        specials.reserve(201087 - 200013 + 1);
        for id in 200013u32..=201087u32 {
            specials.push(Box::leak(format!("<|reserved_{id}|>").into_boxed_str()));
        }
        specials.into_boxed_slice()
    })
}

pub(crate) fn special_tokens_for_encoding(name: &str) -> &'static [&'static str] {
    match name {
        "gpt2" | "r50k_base" | "p50k_base" => GPT2_SPECIALS,
        "p50k_edit" => P50K_EDIT_SPECIALS,
        "cl100k_base" => CL100K_SPECIALS,
        "o200k_base" => O200K_SPECIALS,
        "o200k_harmony" => o200k_harmony_specials(),
        _ => &[],
    }
}

pub(crate) fn contains_disallowed_special(
    text: &str,
    specials: &[&str],
    mode: &SpecialTokenMode,
) -> bool {
    match mode {
        SpecialTokenMode::AllowAll => false,
        SpecialTokenMode::Disallow => specials.iter().any(|&special| text.contains(special)),
        SpecialTokenMode::AllowOnly(allowed) => specials
            .iter()
            .filter(|&&special| !allowed.contains(special))
            .any(|&special| text.contains(special)),
    }
}

pub(crate) fn next_allowed_special<'a>(
    text: &'a str,
    cursor: usize,
    specials: &[&str],
    mode: &SpecialTokenMode,
) -> Option<(usize, &'a str)> {
    let mut best: Option<(usize, &'a str)> = None;
    for &special in specials {
        if !is_special_allowed(special, mode) {
            continue;
        }
        if let Some(relative) = text[cursor..].find(special) {
            let start = cursor + relative;
            match best {
                None => best = Some((start, &text[start..start + special.len()])),
                Some((best_start, best_special)) => {
                    if start < best_start
                        || (start == best_start && special.len() > best_special.len())
                    {
                        best = Some((start, &text[start..start + special.len()]));
                    }
                }
            }
        }
    }
    best
}

pub(crate) fn is_special_allowed(special: &str, mode: &SpecialTokenMode) -> bool {
    match mode {
        SpecialTokenMode::AllowAll => true,
        SpecialTokenMode::Disallow => false,
        SpecialTokenMode::AllowOnly(allowed) => allowed.contains(special),
    }
}
