use std::env;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(has_oscall)");
    println!("cargo::rustc-check-cfg=cfg(target_os, values(\"fullrust\"))");
    // Keep this in sync with the target-specific dependency in Cargo.toml.
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let supported = match env::var("CARGO_CFG_TARGET_OS").unwrap().as_str() {
        "linux" | "fullrust" => {
            env::var("CARGO_CFG_TARGET_ENDIAN").unwrap() == "little"
                && matches!(
                    arch.as_str(),
                    "x86" | "x86_64" | "arm" | "aarch64" | "riscv32" | "riscv64"
                )
        }
        "macos" => matches!(arch.as_str(), "x86_64" | "aarch64"),
        "windows" => matches!(arch.as_str(), "x86" | "x86_64" | "arm" | "aarch64"),
        _ => false,
    };
    if supported && env::var_os("CARGO_FEATURE_STD").is_some() {
        println!("cargo::rustc-cfg=has_oscall");
    }
}
