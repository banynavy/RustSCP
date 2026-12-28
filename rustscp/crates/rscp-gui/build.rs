use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // The window thread also waits for operations of the server, e.g. while files are dragged out.
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:16777216");
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    let ico_src = manifest_dir.join("assets/Application.ico");
    println!("cargo:rerun-if-changed={}", ico_src.display());
    println!("cargo:rerun-if-changed=build.rs");

    if !ico_src.exists() {
        panic!(
            "Application icon not found at {}; cannot embed Windows PE icon resource",
            ico_src.display()
        );
    }

    let ico_dst = out_dir.join("app.ico");
    fs::copy(&ico_src, &ico_dst).expect("failed to copy Application.ico to OUT_DIR");

    let manifest_src = manifest_dir.join("rscp-gui.exe.manifest");
    println!("cargo:rerun-if-changed={}", manifest_src.display());
    if !manifest_src.exists() {
        panic!(
            "Application manifest not found at {}; cannot embed Windows UAC manifest",
            manifest_src.display()
        );
    }
    let manifest_dst = out_dir.join("app.manifest");
    fs::copy(&manifest_src, &manifest_dst)
        .expect("failed to copy rscp-gui.exe.manifest to OUT_DIR");

    let rc_content = r#"1 ICON "app.ico"
1 24 "app.manifest"

1 VERSIONINFO
FILEVERSION 0,1,3,0
PRODUCTVERSION 0,1,3,0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "RustSCP Contributors\0"
            VALUE "FileDescription", "RustSCP - WinSCP-Compatible File Manager\0"
            VALUE "FileVersion", "0.1.3.0\0"
            VALUE "InternalName", "rscp-gui.exe\0"
            VALUE "OriginalFilename", "rscp-gui.exe\0"
            VALUE "ProductName", "RustSCP\0"
            VALUE "ProductVersion", "0.1.3\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#;

    let rc_path = out_dir.join("rscp_gui.rc");
    let res_path = out_dir.join("rscp_gui.res");
    fs::write(&rc_path, rc_content).expect("failed to write rscp_gui.rc");

    let rc_exe = find_rc_exe().expect(
        "Windows SDK rc.exe not found on PATH or in Windows Kits\\10\\bin; required to embed icon",
    );

    let status = Command::new(&rc_exe)
        .current_dir(&out_dir)
        .args([
            "/nologo",
            "/fo",
            res_path.to_str().expect("UTF-8 res path"),
            rc_path.to_str().expect("UTF-8 rc path"),
        ])
        .status()
        .expect("failed to invoke rc.exe");

    assert!(status.success(), "rc.exe failed with status {status}");

    println!("cargo:rustc-link-arg-bin=rscp-gui={}", res_path.display());
}

fn find_rc_exe() -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_bin) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for dir in versions.into_iter().rev() {
            let candidate = dir.join("x64").join("rc.exe");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}
