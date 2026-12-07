use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=icons/icon.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = manifest_dir.join("app.rc");
    let res_path = out_dir.join("swifttunnel_gui.res");

    // Prefer llvm-rc (matches clang-cl / lld-link portable toolchain) and fall
    // back to Windows SDK rc.exe in CI / MSVC Developer Prompt builds.
    let compiled = try_compile_rc("llvm-rc", &rc_path, &res_path, &manifest_dir)
        || try_compile_rc("rc.exe", &rc_path, &res_path, &manifest_dir);

    if compiled && res_path.is_file() {
        println!(
            "cargo:rustc-link-arg-bin=SwiftTunnel={}",
            res_path.display()
        );
    } else {
        println!(
            "cargo:warning=Could not compile Windows resource file (app.rc); exe icon was skipped"
        );
    }
}

fn try_compile_rc(
    tool: &str,
    rc_path: &PathBuf,
    res_path: &PathBuf,
    manifest_dir: &PathBuf,
) -> bool {
    let mut cmd = Command::new(tool);
    cmd.current_dir(manifest_dir);
    if tool == "llvm-rc" {
        cmd.arg("/FO").arg(res_path).arg(rc_path);
    } else {
        cmd.arg("/nologo").arg("/fo").arg(res_path).arg(rc_path);
    }
    matches!(cmd.status(), Ok(status) if status.success())
}
