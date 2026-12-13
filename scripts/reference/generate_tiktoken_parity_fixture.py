#!/usr/bin/env python3
"""Generate the offline tiktoken parity golden fixture for sigil-core.

Builds upstream `tiktoken.Encoding` instances strictly offline from the
committed `zig/tiktoken/src/assets/*.tiktoken` files and upstream regex /
special-token definitions in `tiktoken_ext.openai_public` (zero HTTP calls,
zero SIGIL code calls).
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import random
import sys

import tiktoken
from tiktoken.load import load_tiktoken_bpe
import tiktoken_ext.openai_public as openai_public

ROOT = pathlib.Path(__file__).resolve().parents[2]
ASSETS_DIR = ROOT / "zig" / "tiktoken" / "src" / "assets"
OUTPUT_PATH = ROOT / "crates" / "sigil-core" / "tests" / "fixtures" / "tiktoken_parity_golden.json"

SEED = 0x0053_4947_494C_554D

ENCODINGS = [
    "gpt2",
    "r50k_base",
    "p50k_base",
    "p50k_edit",
    "cl100k_base",
    "o200k_base",
    "o200k_harmony",
]

ALPHABET = [
    " ", "\n", "\t", "a", "b", "c", "I", "'", "t", "s", "m", "d", "l", "v", "r",
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", ".", ",", "!", "?", "-", "_",
    "(", ")", "[", "]", "{", "}", ":", ";", "/", "\\", "<", ">", "|", "é", "ñ", "ü",
    "你", "好", "世", "界", "🧪", "🙂", "क", "ا", "ب", "\u200d", "\u200b", "\u0301",
]

DETERMINISTIC_SAMPLES = [
    "",
    " leading whitespace",
    "can't stop, won't stop",
    "The quick brown fox jumps over the lazy dog.",
    "mañana mañana",
    "mixed こんにちは world 🧪",
    "zero\u200bwidth\u200djoiner",
    "line1\nline2\r\nline3",
    "<|endoftext|>",
    "prefix <|fim_prefix|> suffix",
    "SIGIL <|endofprompt|> tokenizer",
]

SPECIAL_SAMPLES = {
    "gpt2": ["x <|endoftext|> y"],
    "r50k_base": ["x <|endoftext|> y"],
    "p50k_base": ["x <|endoftext|> y"],
    "p50k_edit": ["x <|endoftext|> y", "x <|fim_prefix|> y", "x <|fim_middle|> y", "x <|fim_suffix|> y"],
    "cl100k_base": ["x <|endoftext|> y", "x <|fim_prefix|> y", "x <|endofprompt|> y"],
    "o200k_base": ["x <|endoftext|> y", "x <|endofprompt|> y"],
    "o200k_harmony": [
        "x <|startoftext|> y",
        "x <|endoftext|> y",
        "x <|return|> y",
        "x <|constrain|> y",
        "x <|channel|> y",
        "x <|start|> y",
        "x <|end|> y",
        "x <|message|> y",
        "x <|call|> y",
        "x <|reserved_200013|> y",
    ],
}


def build_offline_encoding(name: str) -> tiktoken.Encoding:
    def offline_load_tiktoken_bpe(blobpath: str, expected_hash: str | None = None) -> dict[bytes, int]:
        asset_name = pathlib.Path(blobpath).name
        asset_path = ASSETS_DIR / asset_name
        if not asset_path.is_file():
            raise FileNotFoundError(f"missing committed tiktoken asset: {asset_path}")
        if expected_hash is not None:
            actual_hash = hashlib.sha256(asset_path.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                raise ValueError(f"sha256 mismatch for {asset_path}: {actual_hash} != {expected_hash}")
        return load_tiktoken_bpe(str(asset_path))

    def offline_data_gym_to_mergeable_bpe_ranks(**_kwargs: object) -> dict[bytes, int]:
        # GPT-2 shares the exact 50,256 BPE ranks of r50k_base.tiktoken.
        return offline_load_tiktoken_bpe("r50k_base.tiktoken")

    orig_load = openai_public.load_tiktoken_bpe
    orig_gym = openai_public.data_gym_to_mergeable_bpe_ranks
    openai_public.load_tiktoken_bpe = offline_load_tiktoken_bpe
    openai_public.data_gym_to_mergeable_bpe_ranks = offline_data_gym_to_mergeable_bpe_ranks
    try:
        ctor = openai_public.ENCODING_CONSTRUCTORS[name]
        return tiktoken.Encoding(**ctor())
    finally:
        openai_public.load_tiktoken_bpe = orig_load
        openai_public.data_gym_to_mergeable_bpe_ranks = orig_gym


def build_samples() -> list[str]:
    rng = random.Random(SEED)
    samples = list(DETERMINISTIC_SAMPLES)
    for _ in range(128):
        length = rng.randrange(0, 96)
        samples.append("".join(ALPHABET[rng.randrange(0, len(ALPHABET))] for _ in range(length)))
    return samples


def main() -> int:
    samples = build_samples()
    ordinary: dict[str, list[list[int]]] = {}
    special: dict[str, list[dict[str, object]]] = {}

    for encoding_name in ENCODINGS:
        enc = build_offline_encoding(encoding_name)
        ordinary[encoding_name] = [enc.encode_ordinary(sample) for sample in samples]
        special[encoding_name] = [
            {
                "sample": sample,
                "allowed_all": enc.encode(sample, allowed_special="all"),
            }
            for sample in SPECIAL_SAMPLES[encoding_name]
        ]

    payload = {
        "schema_version": 1,
        "seed": f"0x{SEED:016x}",
        "encodings": ENCODINGS,
        "samples": samples,
        "ordinary": ordinary,
        "special": special,
    }
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT_PATH} ({len(samples)} samples x {len(ENCODINGS)} encodings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
