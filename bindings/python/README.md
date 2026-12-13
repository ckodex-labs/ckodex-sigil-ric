# Python binding (`sigil-tiktoken`)

The Python binding uses `ctypes` and the SIGIL C ABI (`bindings/c/sigil_tiktoken.h`).

## Install the Python package

```bash
pip install -e bindings/python
# Include optional ECDSA P-384 verification dependency:
pip install -e "bindings/python[verify]"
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

## Offline Session Receipt Verification (`sigil_tiktoken.session_verify`)

`sigil_tiktoken.session_verify` implements the SIGIL v2 offline verifier (`docs/SESSION-VERIFICATION-SPEC.md`) for:

- `verify_direct(receipt_json, artifact_bytes, expected_binding, trust_snapshot, now_unix)`
- `verify_dsse(envelope_json, artifact_bytes, expected_binding, trust_snapshot, now_unix)`
- `verify_signed_trust_snapshot(envelope_json, trust_root_policy)` (k-of-n root threshold verification)
- `canonicalize_json(value)` / `canonicalize_json_bytes(raw)` (restricted RFC 8785 JCS profile)

```python
from sigil_tiktoken import (
    Tokenizer,
    __version__,
    library_version,
    verify_direct,
    verify_dsse,
    verify_signed_trust_snapshot,
)
```

Signature verification requires the `verify` extra (`cryptography>=41`):

```python
from sigil_tiktoken import verify_direct, verify_dsse, verify_signed_trust_snapshot

report = verify_direct(receipt_json, artifact_bytes, expected_binding, trust_snapshot, now_unix=1700000500)
assert report.disposition == "accept"
```

CLI usage (`python3 -m sigil_tiktoken.session_verify` or installed `sigil-verify-session` script):

```bash
python3 -m sigil_tiktoken.session_verify verify-snapshot \
  --file snapshot.signed.json --trust-root trust_root.json
python3 -m sigil_tiktoken.session_verify verify-receipt \
  --receipt receipt.json --artifact artifact.txt --trust-snapshot snapshot.json
```

## Running Tests

```bash
PYTHONPATH="$PWD/bindings/python" pytest -v bindings/python/tests/
```
