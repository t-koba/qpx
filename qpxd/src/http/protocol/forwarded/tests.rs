use super::*;

fn policy(mode: UntrustedForwardedChainPolicy) -> CompiledForwardedPolicy {
    CompiledForwardedPolicy {
        trusted_peers: Arc::from(["10.0.0.0/8".parse().expect("CIDR")]),
        by: Arc::from("qpx-edge"),
        untrusted_chain: mode,
        current_hops: Arc::new(arc_swap::ArcSwap::from_pointee(Default::default())),
    }
}

#[test]
fn discards_untrusted_chain_and_appends_current_hop() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"),
        "for=192.0.2.4".parse().expect("header"),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("x-forwarded-for").expect("ordinary field"),
        "192.0.2.4".parse().expect("header"),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("x-forwarded-host").expect("ordinary field"),
        "old.example".parse().expect("header"),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("x-forwarded-proto").expect("ordinary field"),
        "http".parse().expect("header"),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("x-forwarded-port").expect("ordinary field"),
        "80".parse().expect("header"),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("x-unrelated").expect("ordinary field"),
        "preserved".parse().expect("header"),
    );
    apply_forwarded_policy(
        &mut headers,
        Some(&policy(UntrustedForwardedChainPolicy::Discard)),
        "203.0.113.8".parse().expect("IP"),
        "203.0.113.8".parse().expect("IP"),
        "https",
        Some("example.com"),
    )
    .expect("apply policy");
    assert_eq!(
        headers
            .get(&OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"))
            .expect("Forwarded"),
        "for=203.0.113.8;by=qpx-edge;proto=https;host=example.com"
    );
    assert!(
        !headers.contains_key(
            &OrdinaryHeaderName::try_from("x-forwarded-for").expect("ordinary field")
        )
    );
    assert!(
        !headers.contains_key(
            &OrdinaryHeaderName::try_from("x-forwarded-host").expect("ordinary field")
        )
    );
    assert!(
        !headers.contains_key(
            &OrdinaryHeaderName::try_from("x-forwarded-proto").expect("ordinary field")
        )
    );
    assert!(
        !headers.contains_key(
            &OrdinaryHeaderName::try_from("x-forwarded-port").expect("ordinary field")
        )
    );
    assert_eq!(
        headers
            .get(&OrdinaryHeaderName::try_from("x-unrelated").expect("ordinary field"))
            .expect("unrelated"),
        "preserved"
    );
}

#[test]
fn preserves_only_strict_chain_from_trusted_peer() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"),
        "for=192.0.2.4".parse().expect("header"),
    );
    apply_forwarded_policy(
        &mut headers,
        Some(&policy(UntrustedForwardedChainPolicy::Reject)),
        "10.0.0.8".parse().expect("IP"),
        "10.0.0.8".parse().expect("IP"),
        "http",
        None,
    )
    .expect("trusted peer");
    assert_eq!(
        headers
            .get(&OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"))
            .expect("Forwarded"),
        "for=192.0.2.4, for=10.0.0.8;by=qpx-edge;proto=http"
    );
}

#[test]
fn preserves_quoted_pair_in_trusted_forwarded_chain() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"),
        "for=192.0.2.4;edge=\"west\\,canary\""
            .parse()
            .expect("header"),
    );
    apply_forwarded_policy(
        &mut headers,
        Some(&policy(UntrustedForwardedChainPolicy::Reject)),
        "10.0.0.8".parse().expect("IP"),
        "10.0.0.8".parse().expect("IP"),
        "http",
        None,
    )
    .expect("trusted peer");
    assert_eq!(
        headers
            .get(&OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"))
            .expect("Forwarded"),
        "for=192.0.2.4;edge=\"west,canary\", for=10.0.0.8;by=qpx-edge;proto=http"
    );
}

#[test]
fn proxy_asserted_src_does_not_confer_forwarded_trust() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"),
        "for=192.0.2.4".parse().expect("header"),
    );
    // The trusted L4 sender asserted a source inside trusted_peers, but the
    // physical peer is not: the chain must not be trusted.
    apply_forwarded_policy(
        &mut headers,
        Some(&policy(UntrustedForwardedChainPolicy::Discard)),
        "10.0.0.8".parse().expect("effective IP"),
        "203.0.113.8".parse().expect("direct IP"),
        "http",
        None,
    )
    .expect("apply policy");
    assert_eq!(
        headers
            .get(&OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"))
            .expect("Forwarded"),
        "for=10.0.0.8;by=qpx-edge;proto=http"
    );

    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"),
        "for=192.0.2.4".parse().expect("header"),
    );
    let error = apply_forwarded_policy(
        &mut headers,
        Some(&policy(UntrustedForwardedChainPolicy::Reject)),
        "10.0.0.8".parse().expect("effective IP"),
        "203.0.113.8".parse().expect("direct IP"),
        "http",
        None,
    )
    .expect_err("PROXY-supplied src must not satisfy trusted_peers");
    assert!(error.to_string().contains("untrusted peer"));
}

#[test]
fn direct_peer_confers_trust_and_effective_peer_is_hop_source() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"),
        "for=192.0.2.4".parse().expect("header"),
    );
    apply_forwarded_policy(
        &mut headers,
        Some(&policy(UntrustedForwardedChainPolicy::Reject)),
        "10.1.2.3".parse().expect("effective IP"),
        "10.0.0.8".parse().expect("direct IP"),
        "http",
        None,
    )
    .expect("physically trusted peer");
    assert_eq!(
        headers
            .get(&OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"))
            .expect("Forwarded"),
        "for=192.0.2.4, for=10.1.2.3;by=qpx-edge;proto=http"
    );
}

#[test]
fn rejects_untrusted_chain_when_configured() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("forwarded").expect("ordinary field"),
        "for=192.0.2.4".parse().expect("header"),
    );
    let error = apply_forwarded_policy(
        &mut headers,
        Some(&policy(UntrustedForwardedChainPolicy::Reject)),
        "203.0.113.8".parse().expect("IP"),
        "203.0.113.8".parse().expect("IP"),
        "http",
        None,
    )
    .expect_err("untrusted chain must fail");
    assert!(error.to_string().contains("untrusted peer"));
}
