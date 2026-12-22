use super::*;

#[test]
fn directory_url_is_trimmed_and_missing_or_blank_is_rejected() {
    let staging = "https://acme-staging-v02.api.letsencrypt.org/directory";
    let missing = "acme.directory_url must be set when acme.enabled=true";
    let cases: [(Option<String>, Result<&str, &str>); 3] = [
        (Some(format!("  {staging}  ")), Ok(staging)),
        (None, Err(missing)),
        (Some("   ".to_string()), Err(missing)),
    ];
    for (directory_url, expected) in cases {
        let config = AcmeConfig {
            directory_url,
            ..base_acme_config()
        };
        match expected {
            Ok(url) => assert_eq!(acme_directory_url(&config).expect("directory url"), url),
            Err(message) => {
                let err = acme_directory_url(&config).expect_err("must fail");
                assert!(err.to_string().contains(message), "unexpected error: {err}");
            }
        }
    }
}
