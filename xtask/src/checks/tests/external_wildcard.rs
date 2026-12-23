use super::*;

#[test]
fn external_wildcard_classification_keeps_each_distinct_case() {
    // (dependency spec, rejected because it is an external wildcard)
    let cases = [
        ("\"*\"", true),
        ("\" * \"", true),
        ("\"1\"", false),
        ("{}", true), // no version: a git or bare table has nothing pinned
        ("{ version = \"*\" }", true),
        ("{ version = \"1\" }", false),
        ("{ version = 1 }", true), // malformed version fails closed
        ("{ workspace = true }", false),
        ("{ path = \"../qpx-core\" }", false),
        (
            "{ git = \"https://example.invalid/qpx\", rev = \"abc\" }",
            true,
        ),
        (
            "{ git = \"https://example.invalid/qpx\", version = \"1\" }",
            false,
        ),
        (
            "{ package = \"renamed\", version = \"*\", optional = true }",
            true,
        ),
    ];
    for (spec, expected) in cases {
        let document: toml::Value = toml::from_str(&format!("dep = {spec}")).unwrap();
        assert_eq!(
            dependency_is_external_wildcard(&document["dep"]),
            expected,
            "{spec}"
        );
    }
}

#[test]
fn external_wildcard_violations_cover_every_manifest_dependency_section() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "qpx-xtask-wildcards-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let member = root.join("member");
    fs::create_dir_all(&member).expect("create the fixture workspace");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nworkspace-loose = \"*\"\nworkspace-pinned = \"1\"\n",
    )
    .expect("write the workspace manifest");
    fs::write(
        member.join("Cargo.toml"),
        r#"
            [dependencies]
            loose = "*"
            inherited = { workspace = true }
            local = { path = "../member" }

            [dev-dependencies]
            dev-loose = { version = "*" }

            [build-dependencies]
            build-loose = { git = "https://example.invalid/qpx", rev = "abc" }

            [target.'cfg(unix)'.dependencies]
            target-loose = "*"
            "#,
    )
    .expect("write the member manifest");
    let violations =
        external_wildcard_dependency_violations(&root).expect("the fixture is readable");
    assert_eq!(
        violations,
        [
            "member/Cargo.toml dependencies.loose must use workspace, path, or an explicit version",
            "member/Cargo.toml dev-dependencies.dev-loose must use workspace, path, or an explicit version",
            "member/Cargo.toml build-dependencies.build-loose must use workspace, path, or an explicit version",
            "member/Cargo.toml target.cfg(unix).dependencies.target-loose must use workspace, path, or an explicit version",
            "Cargo.toml workspace.dependencies.workspace-loose must use workspace, path, or an explicit version",
        ]
    );

    // A member directory without a manifest must fail closed, not be skipped.
    fs::remove_file(member.join("Cargo.toml")).expect("remove the member manifest");
    let error = external_wildcard_dependency_violations(&root)
        .expect_err("a member without a manifest must fail closed");
    let manifest = member.join("Cargo.toml");
    assert!(
        error.to_string().contains(&manifest.display().to_string()),
        "unexpected error: {error}"
    );
    fs::remove_dir_all(&root).expect("remove the fixture workspace");
}
