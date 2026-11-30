fn main() {
    println!("cargo:rerun-if-changed=src/iptables_legacy.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        cc::Build::new()
            .file("src/iptables_legacy.c")
            .warnings(true)
            .compile("rvpn_iptables_legacy");
        println!("cargo:rustc-link-lib=ip4tc");
        println!("cargo:rustc-link-lib=ip6tc");
    }
}
