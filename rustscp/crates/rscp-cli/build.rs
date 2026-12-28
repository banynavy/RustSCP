use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // The main thread runs the commands, and a debug build needs more than the usual 1 MB for that.
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:16777216");
    }
}
