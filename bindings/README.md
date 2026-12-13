# Language Bindings

The tokenizer C ABI is exposed from the Zig backend (`zig/tiktoken/src/lib.zig`)
and re-exported through the Rust FFI crate (`crates/sigil-tokenizer` and
`crates/sigil-ffi`), alongside standalone offline v2 session-receipt verifiers.

Available bindings:

- `bindings/c/sigil_tiktoken.h` — stable C header for consumers in C-compatible languages
- `bindings/python/sigil_tiktoken` — Python `ctypes` wrapper (`pyproject.toml`, `pytest` suite) and `sigil_tiktoken.session_verify` offline v2 verifier package (`python3 -m sigil_tiktoken.session_verify`)
- `bindings/go` — Go `cgo` wrapper (`tiktoken`), offline v2 verifier (`sessionverify`), and verifier CLI (`cmd/sigil-verify-session`)

## Build the native library

Build the recommended Rust-produced `libsigil` shared library:

```bash
cargo build -p sigil-ffi --release
bash scripts/build_ffi_shared.sh
```

Or build the Zig library directly as a shared object:

```bash
cd zig/tiktoken
zig build-lib -dynamic -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check -femit-bin=zig-out/lib/libzig_tiktoken.so src/lib.zig
```

On macOS, Zig will typically emit a `.dylib`; on Windows, a `.dll`.

The Go `tiktoken` package and benchmark binary link a static archive:

```bash
mkdir -p zig/tiktoken/zig-out/lib
zig build-lib -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check -femit-bin=zig/tiktoken/zig-out/lib/libzig_tiktoken.a zig/tiktoken/src/lib.zig
```
