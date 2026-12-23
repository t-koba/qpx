use super::*;

#[tokio::test]
async fn handle_request_with_interim_returns_early_hints_for_h2_downstream() {
    early_hints_case(http::Version::HTTP_2, 443).await;
}

#[tokio::test]
async fn handle_request_with_interim_returns_early_hints_for_h1_downstream() {
    early_hints_case(http::Version::HTTP_11, 80).await;
}
