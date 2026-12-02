# Local Response and Routing Guide

`qpxd` can return proxy-local responses without forwarding traffic upstream.
Use this for block pages, maintenance notices, health endpoints, and captive-portal responses.

## 1. Where it works

- Forward proxy:
  - `edges[kind=forward].default_action.type: respond`
  - `edges[kind=forward].rules[].action.type: respond`
- Transparent proxy:
  - `edges[kind=transparent].default_action.type: respond`
  - `edges[kind=transparent].rules[].action.type: respond`
- Reverse proxy:
  - `edges[kind=reverse].routes[].target.type: local_response`
  - `edges[kind=reverse].routes[].http.response_rules[].action.local_response`

## 2. Configuration rules

- `respond` requires `local_response`:
  - `edges[kind=forward|transparent].default_action`
  - `edges[kind=forward|transparent].rules[].action`
- For reverse routes, use exactly one typed `target`:
  - `upstream`
  - `weighted`
  - `ipc`
  - `local_response`
  - `tls_passthrough`
- `target.type: upstream` and weighted backend upstreams use either literal `http://` / `https://` / `ws://` / `wss://` URLs or names declared in top-level `upstreams`.
- `target.type: ipc` uses QPX-IPC fields `mode`, `endpoint`, and `timeout_ms`.
- Reverse routes with `local_response` cannot also configure:
  - `mirrors`
  - `cache`
- TLS passthrough is configured separately:
  - `edges[kind=reverse].routes[].target.type: tls_passthrough`
  - TLS passthrough routes do not support `local_response`.

## 3. Response shape

`local_response` fields:
- `status` (`u16`, default `200`)
- `body` (`string`)
- `content_type` (`string`, optional)
- `headers` (`map<string,string>`, optional)

If `content_type` is omitted and `body` is non-empty, `qpxd` sets:
- `Content-Type: text/plain; charset=utf-8`

## 4. Header policy interaction

- Forward/transparent mode:
  - `headers.response_*` controls are applied to local responses too.
  - `edges[kind=forward|transparent].http.response_rules` can synthesize local responses after an upstream response is observed.
- Reverse mode:
  - Local responses are defined directly in the matched route, and route-level `headers.response_*` controls are still applied.
  - `edges[kind=reverse].routes[].http.response_rules` can also synthesize local responses from upstream response metadata.

## 5. HTTP semantics applied

Even for local responses, `qpxd` keeps RFC-conformant message semantics:
- no response body for `HEAD`
- no response body for `1xx`, `204`, `304`
- hop-by-hop header sanitization and `Via` behavior are kept consistent with proxy paths

## 6. Ready-to-use samples

- `config/usecases/06-local-response/all-modes-policy.yaml`
- `config/usecases/06-local-response/forward-debug.yaml`
- `config/usecases/06-local-response/reverse-maintenance.yaml`
- `config/usecases/06-local-response/transparent-captive-portal.yaml`

## 7. RFC 10088 proxy discovery

[RFC 10088](https://www.rfc-editor.org/rfc/rfc10088) lets a client that
already knows a proxy hostname fetch its PvD Additional Information from
`https://<proxy-host>/.well-known/pvd` over HTTPS on port 443. qpx can publish a
static document with an ordinary TLS-terminated reverse route and
`target.type: local_response`; this does not configure the advertised forward
proxy or enforce its destination rules.

Add a route like this to a TLS-enabled reverse edge for `proxy.example.org`:

```yaml
edges:
  - kind: reverse
    name: proxy-pvd
    listen: 0.0.0.0:443
    tls:
      certificates:
        - sni: proxy.example.org
          cert: "${QPX_TLS_CERT:-/etc/qpx/certs/proxy.example.org.crt}"
          key: "${QPX_TLS_KEY:-/etc/qpx/certs/proxy.example.org.key}"
    routes:
      - name: pvd
        streaming_requirement: preferred
        match:
          host: [proxy.example.org]
          path: ["/.well-known/pvd"]
          method: [GET]
        target:
          type: local_response
          response:
            status: 200
            content_type: application/pvd+json
            body: |
              {
                "identifier": "proxy.example.org.",
                "expires": "${QPX_PVD_EXPIRES}",
                "prefixes": [],
                "proxies": [
                  {
                    "protocol": "http-connect",
                    "proxy": "proxy.example.org:8080",
                    "identifier": "internal"
                  }
                ],
                "proxy-match": [
                  {
                    "domains": ["*.internal.example.org"],
                    "proxies": ["internal"]
                  }
                ]
              }
```

Set `QPX_PVD_EXPIRES` to a future RFC 3339 UTC date-time before loading the
configuration, and refresh/reload the document before it expires. qpx expands
environment variables in the configuration text but does not validate the PvD
JSON or update its expiry. The TLS certificate must validate
`proxy.example.org`, and the PvD `identifier` must match the proxy hostname.
`prefixes` is empty here because this hostname-based proxy PvD has no
Router-Advertisement prefixes.

The example advertises a cleartext HTTP CONNECT listener on port 8080; the TLS
used to fetch the PvD does not secure that separate proxy connection. Configure
that listener separately and advertise only endpoints it actually supports.
`proxy-match` is client-side selection metadata; it neither enforces nor
replaces qpx's access controls, and clients may apply it only to narrow their
own policy. Keep qpx enforcement and qid policy decisions separate, and publish
only destinations the proxy actually supports. Publishing an HTTPS/SVCB `pvd`
parameter is optional DNS work outside qpx, and clients may
still fetch the document without it. Client provisioning and local policy still
govern trust; a network-advertised PvD is not authorization to start using a
proxy. This example covers server-side publication only; it makes no claim
about client implementations or interoperability.

## 8. Quick verification commands

Forward local response:
```bash
target/debug/qpxd run --config config/usecases/06-local-response/forward-debug.yaml
curl -sS -x http://127.0.0.1:18181 -H 'Host: proxy.local' http://proxy.local/proxy/healthz
curl -i -sS -x http://127.0.0.1:18181 http://bad.phishing.invalid/
```

Reverse local response:
```bash
target/debug/qpxd run --config config/usecases/06-local-response/reverse-maintenance.yaml
curl -i -sS -H 'Host: app.example.com' http://127.0.0.1:19181/status
curl -i -sS -H 'Host: app.example.com' http://127.0.0.1:19181/maintenance/window
```

Transparent local response (Host/SNI fallback path):
```bash
target/debug/qpxd run --config config/usecases/06-local-response/transparent-captive-portal.yaml
curl -i -sS -H 'Host: connectivitycheck.gstatic.com' http://127.0.0.1:15181/generate_204
```

Automated end-to-end:
```bash
cargo build -p qpxd
./scripts/e2e-local-response.sh
```
