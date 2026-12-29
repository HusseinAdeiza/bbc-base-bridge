//! Build script: pins the wasm memory maximum and stack size.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        println!("cargo::rustc-link-arg-cdylib=--max-memory=4194304");
        println!("cargo::rustc-link-arg-cdylib=-zstack-size=65536");
    }
}
