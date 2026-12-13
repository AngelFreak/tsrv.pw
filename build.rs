use std::{env, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=SITE_ASSETS");
    let path = env::var("SITE_ASSETS").unwrap_or_else(|_| {
        println!("cargo:rerun-if-changed=tools/assets.py");
        println!("cargo:rerun-if-changed=dist");
        let out = env::var("OUT_DIR").unwrap();
        assert!(
            Command::new("python3")
                .args(["tools/assets.py", &out])
                .status()
                .unwrap()
                .success()
        );
        out
    });
    println!("cargo:rustc-env=SITE_ASSETS={path}");
}
