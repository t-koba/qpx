use std::{env, process::Command};

fn main() {
    const NATIVE: &str = "x86_64-unknown-linux-gnu";
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=QPXD_NO_RELR");
    println!("cargo::rerun-if-env-changed=PATH");

    // Leave non-default linker and codegen choices entirely to the builder.
    if env::var_os("QPXD_NO_RELR").is_none()
        && env::var("HOST").as_deref() == Ok(NATIVE)
        && env::var("TARGET").as_deref() == Ok(NATIVE)
        && env::var("PROFILE").as_deref() == Ok("release")
        && env::var_os("RUSTC_LINKER").is_none()
        && env::var("CARGO_ENCODED_RUSTFLAGS").is_ok_and(|flags| lint_flags_only(&flags))
        && env::var("CARGO_CFG_TARGET_FEATURE").is_ok_and(|features| {
            features
                .split(',')
                .all(|f| !f.is_empty() && f != "crt-static")
        })
        && glibc_version().is_some_and(|v| v >= (2, 36))
    {
        println!("cargo::rustc-link-arg-bin=qpxd=-Wl,-z,pack-relative-relocs");
    }
}

fn lint_flags_only(flags: &str) -> bool {
    if flags.is_empty() {
        return true;
    }
    let mut args = flags.split('\x1f');
    while let Some(arg) = args.next() {
        let Some(name) = ["-A", "-W", "-D", "-F"]
            .into_iter()
            .find_map(|prefix| arg.strip_prefix(prefix))
        else {
            return false;
        };
        if name.is_empty()
            && !args
                .next()
                .is_some_and(|s| !s.is_empty() && !s.starts_with('-'))
        {
            return false;
        }
    }
    true
}

fn glibc_version() -> Option<(u32, u32)> {
    let output = Command::new("getconf")
        .arg("GNU_LIBC_VERSION")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    let (major, minor) = text
        .strip_prefix("glibc ")?
        .strip_suffix('\n')?
        .split_once('.')?;
    let version = (major.parse().ok()?, minor.parse().ok()?);
    (text == format!("glibc {}.{}\n", version.0, version.1)).then_some(version)
}
