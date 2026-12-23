use super::*;

#[test]
fn phase3_proxy_authorization_header_gate_rejects_direct_mutation() {
    assert!(
        present_needles(
            "set_proxy_authorization_header(req.headers_mut(), endpoint.proxy_authorization.as_ref());",
            PROXY_AUTHORIZATION_HEADER_FORBIDDEN,
            )
        .is_empty()
    );
    assert_eq!(
        present_needles(
            "headers.remove(http::header::PROXY_AUTHORIZATION); headers.insert(::http::header::PROXY_AUTHORIZATION, value);",
            PROXY_AUTHORIZATION_HEADER_FORBIDDEN,
        ),
        [
            ".insert(::http::header::PROXY_AUTHORIZATION",
            ".remove(http::header::PROXY_AUTHORIZATION",
        ]
    );
}

#[test]
fn phase3_secure_file_gate_rejects_path_chmod_and_missing_fd_validation() {
    let secure_file = r#"
            fn open_secure_options() {
                validate_secure_file_handle(&file, path)?;
                file.set_permissions(mode)?;
            }
            pub fn validate_secure_file_handle() {
                meta.file_type().is_file();
                if meta.nlink() != 1 {}
                meta.uid();
            }
        "#;
    let tls_ca = r#"
            fn write_text_file() {
                crate::secure_file::open_secure_output_file(path)?;
                file.set_permissions(mode)?;
            }
            fn enforce_private_key_permissions() {
                validate_secure_file_handle(&file, path)?;
                file.set_permissions(mode)?;
            }
        "#;
    let acme = r#"
            fn write_bytes_file() {
                qpx_core::secure_file::open_secure_output_file(path)?;
                file.set_permissions(mode)?;
            }
        "#;
    let shm = r#"
            fn open_shm_file() {
                validate_secure_shm_file(&file, path)?;
                file.set_permissions(mode)?;
            }
        "#;
    let qpxr = r#"
            fn open_secure_file() {
                qpx_core::secure_file::open_secure_output_file(path)?;
            }
        "#;
    assert!(secure_file_write_boundary_violations(secure_file, tls_ca, acme, shm, qpxr).is_empty());

    let bad_secure_file = r#"
            fn open_secure_options() {
                validate_secure_file_handle(&file, path)?;
                fs::set_permissions(path, mode)?;
            }
            pub fn validate_secure_file_handle() {
                meta.file_type().is_file();
            }
        "#;
    let bad_tls_ca = r#"
            fn write_text_file() {
                crate::secure_file::open_secure_output_file(path)?;
                fs::set_permissions(path, mode)?;
            }
            fn enforce_private_key_permissions() {
                fs::set_permissions(path, mode)?;
            }
        "#;
    let bad_acme = r#"
            fn write_bytes_file() {
                qpx_core::secure_file::open_secure_output_file(path)?;
                fs::set_permissions(path, mode)?;
            }
        "#;
    let bad_shm = r#"
            fn open_shm_file() {
                file.set_permissions(mode)?;
                validate_secure_shm_file(&file, path)?;
            }
        "#;
    let bad_qpxr = r#"
            fn open_secure_file() {
                OpenOptions::new().create(true).truncate(true).open(path)?;
                fs::set_permissions(path, mode)?;
            }
        "#;
    assert_eq!(
        secure_file_write_boundary_violations(
            bad_secure_file,
            bad_tls_ca,
            bad_acme,
            bad_shm,
            bad_qpxr,
        ),
        [
            "secure_file validation must reject non-regular, hardlinked, or foreign-owned files",
            "secure output helper must validate and chmod the opened fd",
            "MITM CA material writes must use secure fd helper and fd chmod",
            "MITM CA existing key chmod must validate and chmod the opened fd",
            "ACME material writes must use secure fd helper and fd chmod",
            "SHM ring file must validate the opened fd before fd chmod",
            "qpxr pcapng writer must use secure output helper without path chmod",
        ]
    );
}
