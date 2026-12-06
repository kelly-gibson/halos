fn main() {
    println!("cargo:rerun-if-changed=linker/pvh.ld");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        let manifest_dir =
            std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
        println!("cargo:rustc-link-arg=-T{manifest_dir}/linker/pvh.ld");
    }
}
