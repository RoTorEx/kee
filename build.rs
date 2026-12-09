fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/session/platform.m");
        cc::Build::new()
            .file("src/session/platform.m")
            .flag("-fobjc-arc")
            .compile("kee_session_platform");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=CoreGraphics");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    }
}
