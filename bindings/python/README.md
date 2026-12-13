# Python binding (`sigil-tiktoken`)

The Python binding uses `ctypes` and the SIGIL C ABI (`bindings/c/sigil_tiktoken.h`).

## Install the Python package

```bash
pip install -e bindings/python
```

## Build the native library

Either build the Rust-produced `libsigil` shared library (recommended):

```bash
cargo build -p sigil-ffi --release
bash scripts/build_ffi_shared.sh
```

Or build `zig/tiktoken` directly as a shared library:

```bash
cd zig/tiktoken
zig build-lib -dynamic -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check -femit-bin=zig-out/lib/libzig_tiktoken.dylib src/lib.zig
```

On Linux the output extension is `.so` (`libzig_tiktoken.so` / `libsigil.so`); on Windows, `.dll`.

By default, `sigil_tiktoken` searches:
1. `SIGIL_TIKTOKEN_LIB` (if set in the environment)
2. `$CARGO_TARGET_DIR/{release,debug}/libsigil.{dylib,so,dll}` (when `CARGO_TARGET_DIR` is set) and `target/{release,debug}/libsigil.{dylib,so,dll}`
3. `zig/tiktoken/zig-out/lib/libzig_tiktoken.{dylib,so,dll}` (and `zig_tiktoken.dll`)

## Usage

```python
from sigil_tiktoken import Tokenizer, library_version

print("libsigil version:", library_version())

with Tokenizer.open("cl100k_base") as tok:
    ids = tok.encode("hello world")
    text = tok.decode(ids)
    ver = tok.library_version()
```

Set `SIGIL_TIKTOKEN_LIB` to point at a custom shared library path if the package is installed outside the workspace tree.
