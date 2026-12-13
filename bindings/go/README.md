# Go SDK (`github.com/ckodex-labs/ckodex-sigil-ric/bindings/go`)

Packages and binaries under `bindings/go`:

- `tiktoken` (`bindings/go/tiktoken`): cgo wrapper over the SIGIL Zig tokenizer static archive (`zig/tiktoken/zig-out/lib/libzig_tiktoken.a`) preserving token IDs and UTF-8 byte spans.
- `sessionverify` (`bindings/go/sessionverify`): zero-external-dependency offline v2 session receipt, DSSE/in-toto envelope, and k-of-n `SignedTrustSnapshot` verifier (`VerifyDirect`, `VerifyDSSE`, `VerifySignedTrustSnapshot`, `CanonicalizeJSON`, stdlib `fuzz_test.go`).
- `cmd/sigil-verify-session`: standalone offline verification CLI (`verify-snapshot`, `verify-receipt [--dsse]`).
- `cmd/sigil-bench`: tokenizer benchmark CLI compatible with `bench/corpora/*.json`.

## Build & verify

```bash
mkdir -p ../../zig/tiktoken/zig-out/lib
zig build-lib -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check \
  -femit-bin=../../zig/tiktoken/zig-out/lib/libzig_tiktoken.a \
  ../../zig/tiktoken/src/lib.zig

go vet ./...
go test ./...
go test -fuzz=FuzzCanonicalizeJSON -fuzztime=2s ./sessionverify
go install ./cmd/sigil-verify-session
```
