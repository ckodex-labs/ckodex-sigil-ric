# Go binding

This package wraps the SIGIL tokenizer C ABI through `cgo` (`bindings/c/sigil_tiktoken.h`).

## Prerequisite

Build the static Zig archive first (matching the `#cgo LDFLAGS` in `tiktoken.go`):

```bash
cd zig/tiktoken
zig build-lib -static -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check -femit-bin=zig-out/lib/libzig_tiktoken.a src/lib.zig
```

## Example

```go
import (
	"log"

	"github.com/ckodex-labs/ckodex-sigil-ric/bindings/go/tiktoken"
)

func example() {
	tok, err := tiktoken.Open("cl100k_base")
	if err != nil {
		log.Fatal(err)
	}
	defer tok.Close()

	ids, err := tok.Encode("hello world")
	if err != nil {
		log.Fatal(err)
	}
	_ = ids
}
```
