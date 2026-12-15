//! Builds kv's mark into kv.exe on Windows (assets/kv.rc). The taskbar
//! shows a program's own icon for its windows, and GPUI gives its windows
//! the program's icon 1; without one, Windows draws its blank program icon.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    println!("cargo:rerun-if-changed=assets/kv.rc");
    println!("cargo:rerun-if-changed=assets/kv.ico");
    embed_resource::compile(
        "assets/kv.rc",
        embed_resource::ParamsIncludeDirs(["assets"]),
    )
    .manifest_optional()
    .expect("kv.exe's icon (assets/kv.rc) could not be built in");
}
