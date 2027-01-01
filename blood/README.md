# Blood (`0.0.27`) workspace

`blood/` is a 5-member pure-`std` Blood workspace (`blood/workspace.blood`, `toolchain: "0.0.27"`) providing opt-in native static/shared C ABI backends for SIGIL without changing default Rust or Zig builds.

Zero external `@blood` package dependencies and zero `std.Unsafe` blocks are used across all five members. Each library builds with a unique `--rt-prefix blood_<pkg>_rt` so multiple Blood staticlibs can link into the same binary without symbol collisions.

## Hexagonal Architecture

Every package strictly separates its pure domain kernel (zero `needs`, zero `@export`, zero C FFI) from its driving and driven adapters:

```mermaid
flowchart LR
    subgraph Driving["Driving Adapters (ffi.blood)"]
        CABI["@export C ABI\n(std.hot / caller buffers)"]
    end

    subgraph Kernel["Pure Domain Kernels (zero needs, zero FFI)"]
        Tik["tiktoken/tokenizer.blood\n+ unicode_props.blood"]
        MM["multimodal/fusion.blood"]
        VT["vt/vt.blood + window.blood"]
        VLM["vlm/qwen2vl.blood"]
        TT["token_trajectory/trajectory.blood"]
    end

    subgraph Driven["Driven Adapter (tiktoken/assets_adapter.blood)"]
        Assets["extern service Assets\n(.incbin vocab blobs)"]
    end

    CABI --> Tik
    CABI --> MM
    CABI --> VT
    CABI --> VLM
    CABI --> TT
    Assets --> Tik
```

## Packages

| Package | C ABI prefix | Rust crate (`--features blood-backend`) | Scope |
| --- | --- | --- | --- |
| `blood/tiktoken/` | `blood_tiktoken_*` | `crates/sigil-tokenizer` | Full port of `zig/tiktoken/src/lib.zig`: pure `Tokenizer.from_raw_bytes` kernel, driven `assets_adapter.blood` (`extern service Assets`), all 7 encodings (`gpt2`, `r50k_base`, `p50k_base`, `p50k_edit`, `cl100k_base`, `o200k_base`, `o200k_harmony` incl. `<\|reserved_200013\|>..<\|reserved_201087\|>`), 9 Unicode tables, pre-tokenizers, min-heap BPE merging, UTF-8 validation, opaque `std.hot` handle exports, and single-call `*_into` fast-path exports |
| `blood/multimodal/` | `blood_mm_*` | `crates/sigil-multimodal` | R1–R4 fusion-boundary auditor, `TrustQuery`/`ClampQuery` structs, RIC-R-7 derived-trust clamp, and RIC-R-8 authority-ceiling clamp (`TrustLevel` and `Provenance` discriminants matched to `crates/sigil-core/src/types.rs`) |
| `blood/vt/` | `blood_vt_*` | `crates/sigil-vt` | Ghostty-aligned OSC selector classifier, ECMA-48 CSI decoder, `sgr_conceals`, `find_terminator` (BEL, `ESC \`, UTF-8 `U+009C`, C1 `0x9C`), and bounded 200×48 virtual-window repaint-overwrite detector (`window.blood`) |
| `blood/vlm/` | `blood_vlm_*` | `crates/sigil-perception` | GPT-2 reversible `byte_to_unicode`, Qwen2-VL `grid_for_view`, overflow/bound-checked `placeholders`, framed `image_stream`, and little-endian `ids_sha384` |
| `blood/token_trajectory/` | `blood_tt_*` | *(Blood-only; contract replayed in `sigil-tokenizer/tests/blood_trajectory_replay.rs`)* | Monotonic provenance/taint/ceiling/stage/span trajectory validator (`analyze_trajectory`), stream prefix/suffix divergence analyzer (`compare_streams`), and `trajectory_sha384` |

## Asset embedding (`blood/tiktoken/assets_embed.c`)

The four `.tiktoken` vocabulary files (~6.8 MB) are embedded directly from `zig/tiktoken/src/assets/` via assembler `.incbin` (Mach-O and ELF guarded) with zero duplication in git. `assets_embed.c` exposes `blood_tiktoken_asset_len` and `blood_tiktoken_asset_read`; Blood reads vocabulary bytes through `extern service Assets` without `std.Unsafe`.

## Commands

Requires Blood `0.0.27` on `PATH` (or `BLOOD=/path/to/blood` for Cargo builds). On hosts where Blood `>= 0.0.30` is the default toolchain, pass `BLOOD_TOOLCHAIN=0.0.27` (or `BLOOD_TOOLCHAIN=local`).

```sh
# Via justfile
just blood-check
just blood-test
just blood-cdylib
just blood-verify

# Or directly
cd blood && blood check . && blood lint . && blood test .

# Build a staticlib or cdylib with an emitted C header
blood build tiktoken --release --emit staticlib --rt-prefix blood_tiktoken_rt --emit-header blood_tiktoken.h -o libblood_tiktoken.a
blood build tiktoken --release --emit cdylib --rt-prefix blood_tiktoken_rt --emit-header blood_tiktoken.h -o libblood_tiktoken.dylib
```

Run Rust crates against their opt-in Blood backends:

```sh
BLOOD="$HOME/.blood/bin/blood" cargo test -p sigil-tokenizer --features blood-backend
BLOOD="$HOME/.blood/bin/blood" cargo test -p sigil-core --features sigil-tokenizer/blood-backend
BLOOD="$HOME/.blood/bin/blood" cargo test -p sigil-multimodal --features blood-backend
BLOOD="$HOME/.blood/bin/blood" cargo test -p sigil-vt --features blood-backend
BLOOD="$HOME/.blood/bin/blood" cargo test -p sigil-perception --lib --features blood-backend
BLOOD="$HOME/.blood/bin/blood" cargo test -p sigil-perception --features blood-backend --test blood_replay
```

## Formal verification (`ckodex-blood-verify` suites 21–25)

All five packages are covered by SHA-384-pinned fixtures synced into `crates/sigil-tokenizer/tests/fixtures/` (`blood-manifest.sha384.json`, ML-DSA-87 attested from `ckodex-blood-verify`):

| Suite | Fixture | States / Edges / Rows | Replay test |
| --- | --- | --- | --- |
| `sigil_tiktoken` | `blood-sigil-tiktoken-abi.jsonl` | `96` / `48` / `48` | `crates/sigil-tokenizer/tests/blood_conformance.rs` |
| `sigil_multimodal` | `blood-sigil-multimodal-fusion.jsonl` | `192` / `96` / `96` | `crates/sigil-multimodal/tests/blood_replay.rs` |
| `sigil_vt` | `blood-sigil-vt-scanner.jsonl` | `200` / `100` / `100` | `crates/sigil-vt/tests/blood_replay.rs` |
| `sigil_vlm` | `blood-sigil-vlm-grid.jsonl` | `64` / `32` / `32` | `crates/sigil-perception/tests/blood_replay.rs` |
| `sigil_token_trajectory` | `blood-sigil-token-trajectory.jsonl` | `128` / `64` / `64` | `crates/sigil-tokenizer/tests/blood_trajectory_replay.rs`, `blood/token_trajectory/replay_tests.blood` |

## Benchmarks

Apple Silicon (`darwin arm64`) `ctypes` medians comparing `blood/tiktoken` (`--release`) against `zig/tiktoken` (`ReleaseSafe`), plus microbenchmarks for `multimodal`, `vt`, `vlm`, and `token_trajectory`, are recorded in [docs/measurements/PERF-2026-12-BLOOD-BENCHMARKS.md](../docs/measurements/PERF-2026-12-BLOOD-BENCHMARKS.md).

## Limitations and caveats

- **Pre-alpha toolchain:** Blood `0.0.27` is pre-alpha with no backward-compatibility guarantee before `1.0`.
- **Unaudited crypto:** `blood/vlm/` and `blood/token_trajectory/` call `std.crypto.sha384`, which Blood marks unaudited pre-alpha; do not rely on it alone for production cryptographic custody.
- **Platform verification:** Built and verified on macOS `arm64`. The Linux `x86_64` ELF `.incbin` branch in `blood/tiktoken/assets_embed.c` passed `blood build tiktoken --release --emit staticlib` on `ubuntu-latest` (CI run `53058787631`).
- **C ABI trap checking:** Native Blood `staticlib`/`cdylib` `@export` calls return `0` on trap; Rust wrappers inspect `blood_<pkg>_rt_last_trap_code()` immediately on the same thread when `rc == 0` so traps never masquerade as `Ok`.
- **Exclusive handle leases:** `std.hot.try_box_new_shared` grants exclusive per-call access, so `sigil-tokenizer`'s `BloodHandle` wraps its opaque `u64` handle in a `Mutex<u64>`.
