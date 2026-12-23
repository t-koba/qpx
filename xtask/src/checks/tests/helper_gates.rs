use super::*;

#[test]
fn duplicate_helper_gate_scopes_definitions() {
    let cases = [
        (
            "all functions, any visibility or async",
            DuplicateHelperScope::AllFunctions,
            "fn spawn_qpxd() {}\nasync fn spawn_qpxd() {}\npub fn spawn_qpxd() {}\npub async fn spawn_qpxd() {}\npub(crate) fn spawn_qpxd() {}\npub(crate) async fn spawn_qpxd() {}",
            &["spawn_qpxd"; 6][..],
        ),
        (
            "call is not a definition",
            DuplicateHelperScope::AllFunctions,
            "fn unrelated() { let _ = spawn_qpxd(); }",
            &[],
        ),
        (
            "cfg(test) module in src",
            DuplicateHelperScope::CfgTestOnly,
            "#[cfg(test)]\nmod tests { fn spawn_qpxd() {}\nasync fn wait_for_qpxd() {} }\nmod production { fn spawn_qpxd() {} }",
            &["spawn_qpxd", "wait_for_qpxd"],
        ),
        (
            "cfg(test) function in src",
            DuplicateHelperScope::CfgTestOnly,
            "#[cfg(test)]\nfn spawn_qpxd() {}\nfn wait_for_qpxd() {}",
            &["spawn_qpxd"],
        ),
        (
            "non-test src module",
            DuplicateHelperScope::CfgTestOnly,
            "mod production { pub(crate) async fn spawn_qpxd() {} }",
            &[],
        ),
    ];
    for (name, scope, source, expected) in cases {
        let syntax = syn::parse_file(source).expect("test source should parse");
        let actual = duplicate_helper_definitions(&syntax, TEST_HELPERS, scope);
        let expected: Vec<&str> = expected.to_vec();
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn library_anyhow_gate_classifies_public_surface() {
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "public result alias",
            "pub type BadAlias<T> = anyhow::Result<T>;",
            &["test.rs: pub type BadAlias"],
        ),
        (
            "imported public result alias",
            "use anyhow::Result;\npub type BadAlias<T> = Result<T>;",
            &["test.rs: pub type BadAlias"],
        ),
        (
            "public anyhow error alias",
            "pub type Bad = anyhow::Error;",
            &["test.rs: pub type Bad"],
        ),
        (
            "public anyhow reexport",
            "pub use anyhow::{Error, Result};",
            &[
                "test.rs: pub use anyhow::Result",
                "test.rs: pub use anyhow::Error",
            ],
        ),
        (
            "public result with anyhow error",
            "pub fn bad() -> std::result::Result<(), anyhow::Error> { Ok(()) }",
            &["test.rs: pub fn bad"],
        ),
        (
            "public trait method",
            "pub trait Bad { fn bad(&self) -> anyhow::Result<()>; }",
            &["test.rs: pub trait method bad"],
        ),
        (
            "public trait associated type",
            "pub trait Bad { type Error = anyhow::Error; }",
            &["test.rs: pub trait associated type Error"],
        ),
        (
            "inline public module item",
            "pub mod api { pub fn bad() -> anyhow::Result<()> { Ok(()) } }",
            &["test.rs: pub fn api::bad"],
        ),
        (
            "inline public module reexport",
            "pub mod api { pub use anyhow::Error; }",
            &["test.rs: pub use api::anyhow::Error"],
        ),
        (
            "inline private module item",
            "mod internal { pub fn bad() -> anyhow::Result<()> { Ok(()) } }",
            &[],
        ),
        (
            "public struct field",
            "pub struct Bad { pub error: Option<anyhow::Error> }",
            &["test.rs: pub struct field Bad::error"],
        ),
        (
            "private struct field",
            "pub struct Wrapper { error: anyhow::Error }",
            &[],
        ),
        (
            "public enum variant",
            "pub enum Bad { Backend(anyhow::Error) }",
            &["test.rs: pub enum variant Bad::Backend::0"],
        ),
        (
            "crate-specific error type",
            "pub enum LocalError { Backend(#[from] anyhow::Error) }\npub type LocalResult<T> = std::result::Result<T, LocalError>;\npub fn ok() -> LocalResult<()> { Ok(()) }",
            &[],
        ),
    ];
    for (name, source, expected) in cases {
        let actual = public_anyhow_violations(source);
        let expected: Vec<String> = expected.iter().map(|entry| entry.to_string()).collect();
        assert_eq!(actual, expected, "{name}");
    }
}
