# qpx edge scope

qpx is a fast HTTP proxy and server that handles traffic at the edge. It owns
HTTP protocol processing, routing, TLS, caching, shaping, and enforcement. Its
sister product qid owns user identity, sessions, tokens, user-level policy
decisions, and their audit records.

## Product boundary

qpx is a data plane and policy enforcement point. It handles forward, reverse,
and transparent proxying; HTTP/1.1, HTTP/2, and HTTP/3; CONNECT and related
tunnels; TLS termination, passthrough, and inspection; routing, caching, header
control, rate limits, and traffic audit/telemetry.

qpx does not become an identity provider, user directory, session authority, or
user-policy authority. In particular, it does not validate incoming Bearer/JWT
credentials, perform introspection or DPoP validation, verify signed identity
assertions, trust identity headers, map client-certificate subjects to users,
or match local rules on user identity. Those responsibilities belong in qid or
another identity-aware gateway.

Optional local Basic authentication remains available for small standalone
deployments and tests. It is disabled unless qpxd is built with `auth-basic`.
qpx can also verify downstream TLS client certificates as part of TLS; it does
not turn their subject into a qpx user identity.

## Policy enforcement

qpx's local rule engine evaluates traffic and protocol facts such as source IP,
destination, host, SNI, method, path, headers, protocol version, request and
response sizes, certificate facts, and RPC metadata. It enforces actions such
as allow, block, inspect, tunnel, proxy, or a local response.

An edge or route can call an external decision service using the `authzen` or
`schema_mapped_http` driver. qpx sends the configured PEP signal and executes the
service's supported result; the service-to-service authentication configured
under `security.decisions.services[].auth` is qpx's client authentication, not
validation of the requesting user's credentials. The PEP signal includes
traffic facts, explicitly selected non-sensitive request headers, and optional
Basic-derived user/group data. Incoming `Authorization`, `Proxy-Authorization`,
and `Cookie` values are excluded from that signal. Selected headers remain
caller-supplied facts; qpx does not infer a verified user from them or from
identity-shaped request headers.

If user authentication is required, place qid or another identity-aware
gateway at that boundary and let it own the authentication and user-level
decision. qpx does not classify or strip identity-shaped request headers by
default; ordinary headers follow the configured request-header policy. If an
origin expects an identity assertion, remove or overwrite client-supplied values
at a trusted boundary and restrict direct origin access. qpx does not
authenticate or mint replacement identity headers.

## TLS client certificates

qpx can require client certificates on a TLS listener using `tls.client_ca`,
and can match supported certificate facts where the rule context exposes them.
This is TLS-level verification and traffic enforcement, not certificate-to-user
mapping. Use qid or another identity authority when a certificate must resolve
to a user, group, tenant, or application role.

## Minimal configuration examples

Optional local Basic authentication:

```yaml
security:
  auth:
    users:
      - username: operator
        password: change-me
```

Provider-neutral external policy decision:

```yaml
security:
  decisions:
    services:
      - name: edge-policy
        endpoint: "http://127.0.0.1:8181/authorize"
        contract:
          driver: schema_mapped_http
          profile_id: qpx.generic.v1
          schemas: {}
        pep_signal:
          selected_headers: ["user-agent"]
        response_mapping:
          - target_document: enforceable_effect
            target: /decision
            source: $.decision_response.decision

edges:
  - kind: forward
    name: egress
    listen: "127.0.0.1:8080"
    default_action: { type: block }
    policy_context:
      decision_service: edge-policy
```

The decision-service interface is generic: qpx does not implement provider-
specific token validation or user-directory integration. The canonical schema
and current examples are documented in [`config/README.md`](../config/README.md)
and [`config/usecases/`](../config/usecases/).
