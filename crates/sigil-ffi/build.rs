use std::env;

fn main() {
    // zig_tiktoken is built and linked once by sigil-tokenizer (`links = "zig_tiktoken"`),
    // which exposes DEP_ZIG_TIKTOKEN_LIB_DIR to direct dependents.
    println!("cargo:rerun-if-env-changed=DEP_ZIG_TIKTOKEN_LIB_DIR");
    let _lib_dir = env::var("DEP_ZIG_TIKTOKEN_LIB_DIR")
        .expect("DEP_ZIG_TIKTOKEN_LIB_DIR from sigil-tokenizer");
}
