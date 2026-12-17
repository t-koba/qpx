# qpx edge scope

qpx is a fast HTTP proxy and server that processes traffic at the edge. It owns
HTTP protocol handling, routing, TLS, caching, shaping, and enforcement. qid
owns identity-provider and directory authentication, sessions, token issuance,
user-level policy decisions, and identity audit.

## Product boundary

qpx is a data plane and policy enforcement point for forward, reverse, and
transparent traffic; HTTP/1.1, HTTP/2, and HTTP/3; CONNECT and related tunnels;
TLS termination, passthrough, and inspection; routing, caching, header control,
rate limits, and traffic telemetry.

qpx can map identity context supplied by a trusted upstream or established by
verified TLS client authentication. It does not issue identities, sessions, or
tokens, run user directories, or decide user policy locally. The current
configuration supports trusted-header mapping and reverse-edge mTLS subject
mapping. Incoming Bearer/JWT validation, JWKS discovery, token introspection,
DPoP verification, and signed identity assertions are not currently
implemented. Optional local Basic authentication remains available for small
standalone deployments and tests; it is disabled unless qpxd is built with
`auth-basic`.

## Identity context at the edge

Identity sources are opt-in under `security.identity_sources` and selected by
`policy_context.identity_sources` on an edge or reverse route. When a
`decision_service` is selected, qpx sends the resulting identity context
through its existing signal; qpx does not use it for local identity-based
allow/deny rules. A
selected and usable source is required to derive identity from headers or
client certificates; optional local Basic authentication is a separate source.

A `trusted_headers` source requires `from.trusted_peers` CIDRs and explicit
header-to-field mappings. Trust is based on the immediate peer address, not a
forwarded client address. By default (`strip_from_untrusted: true`), qpx removes
a mapped header before routing or forwarding when no source trusts the direct
peer for that header. If multiple sources map the same header, one source cannot
veto a peer trusted by another; identity resolution still checks the selected
source against its own CIDRs. Setting `strip_from_untrusted: false` preserves a
header as ordinary application data even for untrusted peers. Credential and
framing headers cannot be mapped as identity fields.

An `mtls_subject` source maps the suffix after a matching URI subjectAltName
prefix (`user_from_san_uri_prefix`) to `user`, optionally falling back to the
subject common name, and can attach configured authentication-strength and IdP
labels. It can be
selected only on a reverse edge with `tls.client_ca`; the TLS listener verifies
the client certificate before its subject is used. A missing certificate or
non-matching subject produces no user identity. This mapping does not replace
user authentication or a policy decision by qid or another authority.

Mapped identity fields are part of qpx's existing request context and may be
included in structured access logs. Audit output remains the existing
traffic-policy record, with identity fields controlled by its explicit include
configuration; qpx does not create an identity-provider audit trail.

Example trusted-header source for a forward edge or reverse route:

```yaml
security:
  identity_sources:
    - name: partner-gateway
      type: trusted_headers
      from:
        trusted_peers: ["10.20.0.0/16"]
      headers:
        user: x-authenticated-user
        groups: x-authenticated-groups
      strip_from_untrusted: true

edges:
  - kind: forward
    name: egress
    listen: "127.0.0.1:8080"
    default_action: { type: block }
    policy_context:
      identity_sources: [partner-gateway]
      decision_service: edge-policy
```

Example reverse-edge client-certificate mapping:

```yaml
security:
  identity_sources:
    - name: partner-certificate
      type: mtls_subject
      map:
        user_from_san_uri_prefix: "spiffe://partners.example/workload/"
        user_from_subject_cn: true
        auth_strength: mTLS
        idp: partner-ca

edges:
  - kind: reverse
    name: partner-api
    listen: "0.0.0.0:443"
    tls:
      client_ca: "/etc/qpx/client-ca.pem"
      certificates:
        - sni: "partner-api.example.com"
          cert: "/etc/qpx/certs/partner-api.example.com.crt"
          key: "/etc/qpx/certs/partner-api.example.com.key"
    policy_context:
      identity_sources: [partner-certificate]
      decision_service: edge-policy
    routes:
      - match:
          host: ["partner-api.example.com"]
        target:
          type: upstream
          upstreams: ["http://127.0.0.1:8080"]
```

The examples select an external decision service named `edge-policy`; configure
its endpoint, contract, and response mapping under
`security.decisions.services`. The service remains the policy decision point.

## Policy enforcement

qpx's local rule engine evaluates traffic and protocol facts such as source IP,
destination, host, SNI, method, path, headers, protocol version, request and
response sizes, certificate facts, and RPC metadata. It enforces actions such
as allow, block, inspect, tunnel, proxy, or a local response.

An edge or route can call an external decision service using the `authzen` or
`schema_mapped_http` driver. qpx sends the configured PEP signal and enforces
the service's supported result. Service-to-service authentication under
`security.decisions.services[].auth` authenticates qpx to the decision service;
it is not validation of the requesting user's credentials. Incoming
`Authorization`, `Proxy-Authorization`, and `Cookie` values are excluded from
the signal. Selected headers remain caller-supplied facts unless configured as
a trusted identity source.

The external service can be qid or another policy authority. qpx verifies only
the edge credentials it currently supports, maps the resulting identity
context, and enforces the external decision; identity issuance, account
management, session/token lifecycle, and user-level policy remain outside qpx.

## WebDAV

The embedded WebDAV origin does not authenticate users or apply per-user ACLs.
Although qpx can prepare identity context for its external decision-service
callout, that context is not automatically a WebDAV principal or ACL input.
Deployments requiring user-specific WebDAV access must use an identity-aware
WebDAV backend or gateway.

The canonical schema and current examples are documented in
[`config/README.md`](../config/README.md) and [`config/usecases/`](../config/usecases/).
