fn main() {
    let sdk = "native/lzma-sdk/C";
    let sdk_sources = [
        "native/lzma-sdk/C/LzmaEnc.c",
        "native/lzma-sdk/C/LzFind.c",
        "native/lzma-sdk/C/LzFindMt.c",
        "native/lzma-sdk/C/LzFindOpt.c",
        "native/lzma-sdk/C/Threads.c",
        "native/lzma-sdk/C/CpuArch.c",
        "native/lzma-sdk/C/Alloc.c",
    ];
    println!("cargo:rerun-if-changed=native/lzma_bridge.c");
    for s in &sdk_sources {
        println!("cargo:rerun-if-changed={}", s);
    }

    let mut bridge_build = cc::Build::new();
    bridge_build
        .include(sdk)
        .define("UNICODE", None)
        .define("_UNICODE", None)
        .define("NDEBUG", None)
        .opt_level(3)
        .file("native/lzma_bridge.c");
    bridge_build.compile("lzma_native");

    let mut sdk_build = cc::Build::new();
    sdk_build
        .include(sdk)
        .define("UNICODE", None)
        .define("_UNICODE", None)
        .define("NDEBUG", None)
        .opt_level(3)
        .warnings(false);
    for s in &sdk_sources {
        sdk_build.file(s);
    }
    sdk_build.compile("lzma_sdk");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=assets/app.ico");
        let mut res = winres::WindowsResource::new();
        if std::path::Path::new("assets/app.ico").exists() {
            res.set_icon("assets/app.ico");
        }
        res.set("ProductName", "VRC Hot Uploader");
        res.set("FileDescription", "VRC Hot Uploader (Rust + WebView2)");
        if res.compile().is_err() {
            // Fallback for Linux cross-compilation to Windows MSVC using llvm-rc
            if let Ok(out_dir) = std::env::var("OUT_DIR") {
                let rc_path = std::path::Path::new(&out_dir).join("resource.rc");
                let res_path = std::path::Path::new(&out_dir).join("resource.res");
                if rc_path.exists() {
                    let mut cmd = std::process::Command::new("llvm-rc");
                    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
                        cmd.arg("/I").arg(manifest_dir);
                    }
                    let ok = cmd
                        .arg("/FO")
                        .arg(&res_path)
                        .arg(&rc_path)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                    if ok && res_path.exists() {
                        println!("cargo:rustc-link-arg-bins={}", res_path.display());
                    }
                }
            }
        }
    }
}
