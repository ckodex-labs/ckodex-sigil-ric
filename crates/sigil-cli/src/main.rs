fn main() {
    // run_exit_code() renders errors itself (plain text or a JSON error
    // envelope when --format json or piped auto); main maps non-zero to exit.
    let code = sigil_cli::run_exit_code();
    if code != 0 {
        std::process::exit(code);
    }
}
