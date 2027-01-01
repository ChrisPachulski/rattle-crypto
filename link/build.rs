//! Compiles rattle_crypto's C. ../BUILD.bazel builds the same file.

fn main() {
    println!("cargo:rerun-if-changed=../c");
    println!("cargo:rerun-if-changed=build.rs");
    cc::Build::new()
        .flag("-fvisibility=hidden")
        .file("../c/gcm.c")
        .compile("rattle_crypto");
}
