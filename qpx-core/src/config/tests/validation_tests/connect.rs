use super::*;

#[test]
fn load_config_validates_connect_ip_device_and_network_policy() {
    let dir = unique_tmp_dir();
    fs::create_dir_all(&dir).expect("mkdir");
    let cfg = dir.join("connect-ip.yaml");
    let config = |device: &str| {
        format!(
            r#"edges:
- kind: forward
  name: masque
  listen: 127.0.0.1:18080
  default_action:
    type: direct
  http3:
    enabled: true
    connect_ip:
      enabled: true
      uri_template: https://masque.example/.well-known/masque/ip/{{target}}/{{ipproto}}/
      allowed_source_cidrs: [192.0.2.0/24]
      allowed_destination_cidrs: [198.51.100.0/24]
      device: "{device}""#
        )
    };
    write_config(&cfg, &config("auto")).expect("write");
    let loaded = load_config(&cfg).expect("valid CONNECT-IP configuration");
    assert_eq!(
        loaded.edges[0]
            .as_ingress()
            .and_then(|edge| edge.http3.as_ref())
            .and_then(|http3| http3.connect_ip.as_ref())
            .and_then(|connect_ip| connect_ip.device.as_deref()),
        Some("auto")
    );
    write_config(&cfg, &config("")).expect("write");
    assert!(load_config(&cfg).is_err());
    let relative_dll = config("auto").replace(
        "      device: \"auto\"",
        "      device: \"auto\"\n      wintun_dll: relative/wintun.dll",
    );
    write_config(&cfg, &relative_dll).expect("write");
    assert!(load_config(&cfg).is_err());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn load_config_validates_connect_udp_settings() {
    let dir = unique_tmp_dir();
    fs::create_dir_all(&dir).expect("mkdir");
    let cfg = dir.join("connect-udp.yaml");
    let config = |extra: &str| {
        format!(
            r#"edges:
- kind: forward
  name: masque
  listen: 127.0.0.1:18080
  default_action:
    type: direct
  http3:
    enabled: true
    listen: 127.0.0.1:18443
    connect_udp:
      enabled: true{extra}"#
        )
    };
    fn connect_udp(config: &Config) -> &ConnectUdpConfig {
        config.edges[0]
            .as_ingress()
            .and_then(|edge| edge.http3.as_ref())
            .and_then(|http3| http3.connect_udp.as_ref())
            .expect("connect_udp")
    }
    write_config(&cfg, &config("")).expect("write");
    let loaded = load_config(&cfg).expect("valid CONNECT-UDP configuration");
    assert_eq!(connect_udp(&loaded).idle_timeout_secs, 120);
    assert!(connect_udp(&loaded).allowed_destination_cidrs.is_empty());
    write_config(
        &cfg,
        &config("\n      idle_timeout_secs: 30\n      allowed_destination_cidrs: [192.0.2.0/24, '2001:db8::/32']"),
    )
    .expect("write");
    let loaded = load_config(&cfg).expect("valid CONNECT-UDP configuration");
    assert_eq!(connect_udp(&loaded).idle_timeout_secs, 30);
    assert_eq!(
        connect_udp(&loaded).allowed_destination_cidrs,
        ["192.0.2.0/24", "2001:db8::/32"]
    );
    write_config(
        &cfg,
        &config("\n      allowed_destination_cidrs: [192.0.2.0/33]"),
    )
    .expect("write");
    let err = load_config(&cfg).expect_err("invalid CONNECT-UDP destination CIDR");
    assert!(
        format!("{err:#}")
            .contains("http3.connect_udp.allowed_destination_cidrs entry 192.0.2.0/33 is invalid"),
        "unexpected error: {err:#}"
    );
    fs::remove_dir_all(&dir).ok();
}
