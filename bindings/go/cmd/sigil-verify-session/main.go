package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ckodex-labs/ckodex-sigil-ric/bindings/go/sessionverify"
)

type snapshotCLIReport struct {
	Valid      bool                       `json:"valid"`
	SnapshotID string                     `json:"snapshot_id,omitempty"`
	Version    uint64                     `json:"version,omitempty"`
	Keys       []sessionverify.TrustedKey `json:"keys,omitempty"`
	Error      string                     `json:"error,omitempty"`
}

func emitJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func dieUsage(msg string) int {
	fmt.Fprintln(os.Stderr, msg)
	return 2
}

func optPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func runVerifySnapshot(args []string) int {
	fs := flag.NewFlagSet("verify-snapshot", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	filePath := fs.String("file", "", "Path to SignedTrustSnapshot JSON file")
	rootPath := fs.String("trust-root", "", "Path to TrustRootPolicy JSON file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*filePath) == "" || strings.TrimSpace(*rootPath) == "" || fs.NArg() > 0 {
		return dieUsage("usage: sigil-verify-session verify-snapshot --file <path> --trust-root <path>")
	}
	snapBytes, err := os.ReadFile(*filePath)
	if err != nil {
		return dieUsage(fmt.Sprintf("read snapshot %q: %v", *filePath, err))
	}
	rootBytes, err := os.ReadFile(*rootPath)
	if err != nil {
		return dieUsage(fmt.Sprintf("read trust root %q: %v", *rootPath, err))
	}
	var policy sessionverify.TrustRootPolicy
	if err := sessionverify.DecodeStrict(rootBytes, &policy); err != nil {
		emitJSON(snapshotCLIReport{Valid: false, Error: err.Error()})
		return 1
	}
	snap, err := sessionverify.VerifySignedTrustSnapshot(snapBytes, policy)
	if err != nil {
		emitJSON(snapshotCLIReport{Valid: false, Error: err.Error()})
		return 1
	}
	emitJSON(snapshotCLIReport{
		Valid:      true,
		SnapshotID: snap.SnapshotID,
		Version:    snap.Version,
		Keys:       snap.Keys,
	})
	return 0
}

func loadSnapshotForCLI(snapPath, rootPath string) (sessionverify.TrustSnapshot, error) {
	snapBytes, err := os.ReadFile(snapPath)
	if err != nil {
		return sessionverify.TrustSnapshot{}, fmt.Errorf("read trust snapshot %q: %w", snapPath, err)
	}
	var snap sessionverify.TrustSnapshot
	if strings.TrimSpace(rootPath) != "" {
		rootBytes, err := os.ReadFile(rootPath)
		if err != nil {
			return sessionverify.TrustSnapshot{}, fmt.Errorf("read trust root %q: %w", rootPath, err)
		}
		var policy sessionverify.TrustRootPolicy
		if err := sessionverify.DecodeStrict(rootBytes, &policy); err != nil {
			return sessionverify.TrustSnapshot{}, fmt.Errorf("decode trust root: %w", err)
		}
		return sessionverify.VerifySignedTrustSnapshot(snapBytes, policy)
	}
	if err := sessionverify.DecodeStrict(snapBytes, &snap); err != nil {
		return sessionverify.TrustSnapshot{}, fmt.Errorf("decode trust snapshot: %w", err)
	}
	return snap, nil
}

func runVerifyReceipt(args []string) int {
	fs := flag.NewFlagSet("verify-receipt", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	receiptPath := fs.String("receipt", "", "Path to SignedSessionReceipt or DsseEnvelope JSON")
	artifactPath := fs.String("artifact", "", "Path to retained artifact bytes")
	snapPath := fs.String("trust-snapshot", "", "Path to TrustSnapshot or SignedTrustSnapshot JSON")
	rootPath := fs.String("trust-root", "", "Optional TrustRootPolicy JSON for SignedTrustSnapshot")
	dsseMode := fs.Bool("dsse", false, "Verify DSSE in-toto envelope instead of direct receipt")
	tenant := fs.String("tenant", "", "Expected tenant_id")
	session := fs.String("session", "", "Expected session_id")
	turn := fs.String("turn", "", "Expected turn_id")
	attempt := fs.String("attempt", "", "Expected attempt_id")
	nowUnix := fs.Int64("now-unix", -1, "Evaluation timestamp override (Unix seconds)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*receiptPath) == "" || strings.TrimSpace(*artifactPath) == "" ||
		strings.TrimSpace(*snapPath) == "" || fs.NArg() > 0 {
		return dieUsage("usage: sigil-verify-session verify-receipt --receipt <path> --artifact <path> --trust-snapshot <path> [--trust-root <path>] [--dsse]")
	}
	receiptBytes, err := os.ReadFile(*receiptPath)
	if err != nil {
		return dieUsage(fmt.Sprintf("read receipt %q: %v", *receiptPath, err))
	}
	artifactBytes, err := os.ReadFile(*artifactPath)
	if err != nil {
		return dieUsage(fmt.Sprintf("read artifact %q: %v", *artifactPath, err))
	}
	snapshot, err := loadSnapshotForCLI(*snapPath, *rootPath)
	if err != nil {
		return dieUsage(err.Error())
	}
	evalNow := *nowUnix
	if evalNow < 0 {
		evalNow = time.Now().Unix()
	}
	expected := sessionverify.ExpectedBinding{
		TenantID:  optPtr(*tenant),
		SessionID: optPtr(*session),
		TurnID:    optPtr(*turn),
		AttemptID: optPtr(*attempt),
	}
	var report sessionverify.VerificationReport
	if *dsseMode {
		report, err = sessionverify.VerifyDSSE(receiptBytes, artifactBytes, expected, snapshot, evalNow)
	} else {
		report, err = sessionverify.VerifyDirect(receiptBytes, artifactBytes, expected, snapshot, evalNow)
	}
	if err != nil {
		return dieUsage(fmt.Sprintf("verify failed: %v", err))
	}
	emitJSON(report)
	if report.Disposition == sessionverify.DispositionAccept {
		return 0
	}
	return 1
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(dieUsage("usage: sigil-verify-session <verify-snapshot|verify-receipt> [flags]"))
	}
	switch os.Args[1] {
	case "verify-snapshot":
		os.Exit(runVerifySnapshot(os.Args[2:]))
	case "verify-receipt":
		os.Exit(runVerifyReceipt(os.Args[2:]))
	default:
		os.Exit(dieUsage(fmt.Sprintf("unknown subcommand %q (expected verify-snapshot or verify-receipt)", os.Args[1])))
	}
}
