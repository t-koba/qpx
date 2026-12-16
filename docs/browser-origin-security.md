# Browser origin security

qpx reverse routes can act as a browser-facing origin policy enforcement
point. All policy surfaces are explicit opt-ins under `routes[].http`; target
responses cannot widen a configured policy.

```yaml
http:
  cors:
    allowed_origins: [https://app.example]
    allowed_methods: [GET, POST]
    allowed_headers: [content-type, authorization]
    allow_credentials: true
    max_age_seconds: 600
  fetch_metadata:
    allowed_sites: [same-origin, same-site]
    allowed_modes: [navigate, cors]
    allowed_destinations: [document, empty]
    allow_missing: false
    require_user_activation_for_navigation: true
  browser_security:
    content_security_policy: "default-src 'self'; object-src 'none'"
    referrer_policy: strict-origin-when-cross-origin
    permissions_policy: "camera=(), geolocation=(self)"
    cross_origin_opener_policy: same-origin
    cross_origin_embedder_policy: require-corp
    cross_origin_resource_policy: same-origin
    x_content_type_options: nosniff
    origin_agent_cluster: "?1"
    reporting_endpoints: 'default="/reports"'
    timing_allow_origin: https://app.example
    accept_ch: Sec-CH-UA, Sec-CH-UA-Mobile
    critical_ch: Sec-CH-UA-Mobile
  cookies:
    require_secure: true
    require_http_only: true
    same_site: lax
    require_partitioned: false
    max_field_bytes: 16384
```

Fetch Metadata fields use singleton semantics. Unknown values, partial field
sets, and disallowed site, mode, destination, or navigation activation are
rejected before origin dispatch. `allow_missing` must be chosen deliberately:
keep it false for browser-only endpoints and enable it only when non-browser
clients must use the same route.

`browser_security` values are parsed according to their individual grammars at
configuration load. Duplicate directives and inconsistent combinations such
as a Critical-CH value absent from Accept-CH fail startup. To roll back a
previously emitted hint opt-in, configure `accept_ch: ""`: qpx emits a
present-but-empty Accept-CH field, which clears persisted client hints,
whereas omitting `accept_ch` emits no field at all. qpx removes every
managed target-provided value before applying the configured value.

Cookie enforcement parses every Set-Cookie field independently and preserves
field multiplicity and the cookie-pair's quoted wire form. `SameSite=None` and
`Partitioned` require Secure. A policy
that requires Secure fails closed on a connection qpx does not recognize as a
secure origin; configure TLS termination consistently.

## Reporting endpoint

A dedicated route can terminate Reporting API uploads instead of proxying
them:

```yaml
- match:
    method: [POST]
    path: [/reports]
  http:
    reporting_collector:
      max_body_bytes: 262144
      max_reports: 128
      accept_legacy_csp_reports: false
  target:
    type: local_response
    response: {status: 204}
```

The collector intercepts the selected route after route and access policy
enforcement. It accepts `application/reports+json`, validates a bounded array
of report objects, returns 204 with `Cache-Control: no-store`, writes structured
report type and URL events, and increments
`qpx_browser_reports_received_total`. Submitted report URLs (`url` and legacy
`document-uri`) are redacted with the unified observability sensitive
query-key policy before emission, matching access/export/OTEL telemetry;
unconfigured keys pass through unchanged. The configured target is intentionally
not invoked. Legacy `application/csp-report` is available only through the
explicit compatibility switch.

## Client certificate forwarding

RFC 9440 forwarding requires reverse TLS client authentication and explicit
route opt-in:

```yaml
http:
  client_certificate:
    include_chain: true
    reject_inbound: true
    max_certificate_bytes: 65536
    max_chain_certificates: 16
    max_field_bytes: 131072
    max_total_field_bytes: 262144
```

qpx always removes untrusted inbound Client-Cert and Client-Cert-Chain fields.
With `reject_inbound: true`, an attempted injection returns 400. Only the DER
certificates authenticated on the current TLS connection are serialized as
Structured Fields; chain order is preserved and the end-entity certificate
cannot be duplicated in the chain.

## Experimental RateLimit fields

Set `experimental_rate_limit_fields: true` on an enabled rate-limit policy with
a fixed quota to emit the current draft RateLimit-Policy and RateLimit fields.
The switch is intentionally explicit because the document is not yet an RFC.
Generated 429 responses retain Retry-After and add
`Cache-Control: private, no-store`.
