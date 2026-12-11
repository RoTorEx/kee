fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/session/platform.m");
        println!("cargo:rerun-if-changed=src/gui_add.m");
        println!("cargo:rerun-if-changed=src/gui_dialogs.m");
        cc::Build::new()
            .file("src/session/platform.m")
            .file("src/gui_add.m")
            .file("src/gui_dialogs.m")
            .flag("-fobjc-arc")
            .compile("kee_session_platform");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=CoreGraphics");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    }
}
