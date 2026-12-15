//! Real-process tests for the pinned-tool primitive. Each tool is a tiny
//! `/bin/sh` script written to the temp dir, so spawn, pipes, exit status and
//! kill all run for real.

use super::{ExecLimits, PinnedTool};
use sigil_multimodal::PerceptionError;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Larger than any OS pipe buffer, so an unread input is always observed.
const LARGE_INPUT: usize = 1 << 20;

struct Script(PathBuf);

impl Script {
    fn new(tag: &str, body: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("sigil-pinned-{tag}-{}", std::process::id()));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        Self(path)
    }

    fn tool(&self) -> PinnedTool {
        PinnedTool::pin(self.0.clone(), Vec::new(), "test".to_string()).expect("pin")
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn failure_message(err: PerceptionError) -> String {
    match err {
        PerceptionError::ExtractorFailed(message) => message,
        other => panic!("expected ExtractorFailed, got {other:?}"),
    }
}

#[test]
fn stdin_reaches_the_tool_and_stdout_comes_back() {
    let script = Script::new("cat", "exec cat");
    let run = script.tool().run(b"artifact bytes").expect("run");
    assert_eq!(run.output, b"artifact bytes");
    assert!(!run.input_unread);
}

#[test]
fn a_tool_that_reads_everything_is_complete_even_for_large_input() {
    let script = Script::new("drain", "cat >/dev/null; echo ok");
    let run = script.tool().run(&vec![b'a'; LARGE_INPUT]).expect("run");
    assert_eq!(run.output, b"ok\n");
    assert!(!run.input_unread);
}

#[test]
fn a_tool_that_exits_without_reading_its_input_is_declared_incomplete() {
    // Closing stdin then exiting 0 is what a tool that stops at the end of an
    // embedded image does with bytes appended after it.
    let script = Script::new("early", "exec 0<&-; echo partial");
    let run = script
        .tool()
        .run(&vec![b'a'; LARGE_INPUT])
        .expect("clean exit is output");
    assert_eq!(run.output, b"partial\n");
    assert!(
        run.input_unread,
        "unread input must be declared, never silent"
    );
}

#[test]
fn non_zero_exit_is_an_error_carrying_the_stderr_tail() {
    let script = Script::new("fail", "echo 'model file missing' >&2; exit 3");
    let message = failure_message(script.tool().run(b"x").expect_err("must fail"));
    assert!(message.contains("exited with"), "{message}");
    assert!(message.contains("model file missing"), "{message}");
}

#[test]
fn a_wedged_tool_is_killed_at_the_deadline() {
    let script = Script::new("wedge", "exec sleep 30");
    let limits = ExecLimits {
        timeout: Duration::from_millis(300),
        ..ExecLimits::default()
    };
    let started = Instant::now();
    let err = script
        .tool()
        .with_limits(limits)
        .run(b"")
        .expect_err("must time out");
    assert!(failure_message(err).contains("timed out"));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the deadline bounds the run"
    );
}

#[test]
fn stdout_beyond_the_cap_is_an_error_not_a_truncated_result() {
    let script = Script::new("flood", "head -c 4096 /dev/zero");
    let limits = ExecLimits {
        max_stdout_bytes: 1024,
        ..ExecLimits::default()
    };
    let err = script
        .tool()
        .with_limits(limits)
        .run(b"")
        .expect_err("must refuse");
    assert!(failure_message(err).contains("more than 1024 bytes"));
}

#[test]
fn stdout_exactly_at_the_cap_is_accepted() {
    let script = Script::new("atcap", "head -c 1024 /dev/zero");
    let limits = ExecLimits {
        max_stdout_bytes: 1024,
        ..ExecLimits::default()
    };
    let run = script
        .tool()
        .with_limits(limits)
        .run(b"")
        .expect("at the cap is fine");
    assert_eq!(run.output.len(), 1024);
}

#[test]
fn extract_rejects_non_utf8_output() {
    let script = Script::new("binary", "printf '\\377\\376'");
    let message = failure_message(script.tool().extract(b"x").expect_err("non-UTF-8"));
    assert!(message.contains("non-UTF-8"), "{message}");
}

#[test]
fn extra_args_follow_the_pinned_args() {
    let script = Script::new("args", "printf '%s,' \"$@\"");
    let mut tool = script.tool();
    tool.args = vec!["pinned".to_string()];
    let run = tool.run_with(b"", &["extra".to_string()]).expect("run");
    assert_eq!(run.output, b"pinned,extra,");
}

#[test]
fn identity_records_the_name_and_the_pinned_digest() {
    let script = Script::new("ident", "true");
    let tool = script.tool();
    assert_eq!(tool.binary_digest.len(), 96, "SHA-384 hex");
    let id = tool.identity("external-ocr");
    assert_eq!(id.name, "external-ocr");
    assert_eq!(id.config_digest, tool.binary_digest);
}

#[test]
fn pinning_a_missing_binary_fails() {
    let missing = PathBuf::from("/nonexistent/sigil-no-such-tool");
    assert!(PinnedTool::pin(missing, Vec::new(), "v".to_string()).is_err());
}

/// Staging a private verified copy avoids `ETXTBSY` on an unmodified binary
/// held open for writing, while still rejecting any post-pin byte mutation.
#[cfg(target_os = "linux")]
#[test]
fn staged_execution_ignores_unmodified_open_writer_and_rejects_mutation() {
    let script = Script::new("busy", "exec cat");
    let tool = script.tool();
    let held = std::fs::OpenOptions::new()
        .write(true)
        .open(&script.0)
        .expect("hold without truncating");
    let out = tool.run(b"ok").expect("verified bytes run cleanly");
    drop(held);
    assert_eq!(out.output, b"ok");
    std::fs::write(&script.0, "#!/bin/sh\necho tampered\n").expect("mutate");
    let err = tool.run(b"ok").expect_err("tampered bytes must fail");
    assert!(failure_message(err).contains("digest changed since pinning"));
}

#[cfg(unix)]
#[test]
fn staged_execution_runs_private_readonly_copy_immune_to_source_swap() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join("selfcheck.sh");
    let flag = dir.path().join("ready");
    let body = format!(
        "#!/bin/sh\nprintf '%s' \"$0\"\ntouch '{}'\nsleep 0.25\nprintf '|%s' \"$(cat)\"\n",
        flag.display()
    );
    std::fs::write(&bin, body).expect("write");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let tool = PinnedTool::pin(bin.clone(), Vec::new(), "v".to_string()).expect("pin");
    let handle = std::thread::spawn(move || tool.run(b"payload"));
    for _ in 0..100 {
        if flag.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(flag.exists(), "child started");
    std::fs::write(&bin, "#!/bin/sh\necho SWAPPED\nexit 9\n").expect("overwrite source mid-run");
    let out = handle.join().expect("thread").expect("run");
    let text = String::from_utf8(out.output).expect("utf8");
    let (argv0, payload) = text.split_once('|').expect("separator");
    assert_ne!(std::path::Path::new(argv0), bin.as_path());
    assert_eq!(payload, "payload");
    assert!(!std::path::Path::new(argv0).exists(), "staging dir cleaned");
}

#[test]
fn modified_binary_after_pin_is_rejected_and_secrets_are_not_inherited() {
    let script = Script::new(
        "envcheck",
        "printf '%s' \"${CARGO_MANIFEST_DIR:-stripped}\"",
    );
    let tool = script.tool();

    // CARGO_MANIFEST_DIR is present in the test process, so receiving "stripped"
    // proves child spawn strips non-allowlisted ambient variables.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let out = tool.run(b"").expect("unmodified script runs");
    assert_eq!(out.output, b"stripped");

    // Mutate binary on disk after pinning: pre-spawn verification must fail closed.
    std::fs::write(&script.0, "#!/bin/sh\necho tampered\n").expect("overwrite");
    let err = tool.run(b"").expect_err("tampered binary must fail");
    assert!(failure_message(err).contains("digest changed since pinning"));
}

#[test]
fn pin_canonicalizes_relative_path_and_run_rejects_relative_binary() {
    let script = Script::new("relcheck", "echo ok");
    let mut tool = script.tool();
    assert!(tool.binary.is_absolute());

    // Relative binary paths must never rely on PATH at spawn time.
    tool.binary = PathBuf::from("echo");
    let err = tool.run(b"").expect_err("relative binary path must fail");
    assert!(failure_message(err).contains("binary path must be absolute"));
}

#[cfg(unix)]
#[test]
fn rejects_world_writable_and_symlink_binaries() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join("ww.sh");
    std::fs::write(&bin, "#!/bin/sh\necho hi\n").expect("write");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let tool = PinnedTool::pin(bin.clone(), Vec::new(), "v".to_string()).expect("pin");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777)).expect("chmod ww");
    let err = tool.run(b"").expect_err("world-writable must fail");
    assert!(failure_message(err).contains("world-writable"));

    let link = dir.path().join("link.sh");
    symlink(&bin, &link).expect("symlink");
    let mut symlink_tool = PinnedTool {
        binary: link,
        ..tool
    };
    let err = symlink_tool.run(b"").expect_err("symlink must fail");
    assert!(failure_message(err).contains("symlink"));
    symlink_tool.binary = bin;
}

#[cfg(unix)]
#[test]
fn rejects_fifo_without_blocking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let regular = dir.path().join("ok.sh");
    std::fs::write(&regular, "#!/bin/sh\necho ok\n").expect("write");
    let fifo = dir.path().join("pipe");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(status.success());
    let started = Instant::now();
    assert!(PinnedTool::pin(regular, Vec::new(), "v".to_string()).is_ok());
    let mut fifo_tool = PinnedTool {
        binary: fifo.clone(),
        args: Vec::new(),
        version: "v".to_string(),
        binary_digest: "00".repeat(48),
        model_digests: Vec::new(),
        limits: ExecLimits::default(),
    };
    let err = fifo_tool.run(b"").expect_err("fifo must fail fast");
    assert!(failure_message(err).contains("regular file"));
    assert!(PinnedTool::pin(fifo, Vec::new(), "v".to_string()).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    fifo_tool.binary_digest.clear();
}

#[cfg(unix)]
#[test]
fn timeout_kills_entire_process_group_including_grandchildren() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pid_file = dir.path().join("grandchild.pid");
    let script = Script::new(
        "pgkill",
        &format!("sleep 30 &\necho $! > '{}'\nwait", pid_file.display()),
    );
    let limits = ExecLimits {
        timeout: Duration::from_millis(250),
        ..ExecLimits::default()
    };
    let err = script
        .tool()
        .with_limits(limits)
        .run(b"")
        .expect_err("timeout");
    assert!(failure_message(err).contains("timed out"));

    let raw_pid = std::fs::read_to_string(&pid_file).expect("grandchild pid");
    let pid_num: i32 = raw_pid.trim().parse().expect("numeric pid");
    let pid = rustix::process::Pid::from_raw(pid_num).expect("valid pid");
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        rustix::process::test_kill_process(pid).is_err(),
        "grandchild process {pid_num} must be terminated with process group"
    );
}
