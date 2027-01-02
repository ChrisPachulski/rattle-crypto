//! Compiles the C of //native/gcm, which tests/native.rs calls.

fn main() {
    println!("cargo:rerun-if-changed=../native/gcm/c/gcm.c");
    cc::Build::new().opt_level(2).file("../native/gcm/c/gcm.c").compile("rattle_gcm");
}
