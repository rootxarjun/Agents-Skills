---
skill: internal-network-information-disclosure
name: Internal Network Information Disclosure
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021, A01:2021]
cwe: [CWE-200]
tags: [vapt, disclosure, network, topology]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Internal Network Information Disclosure

## Purpose
Detect disclosure of internal network topology — hostnames, service
names, DB endpoints, internal URLs, load balancer names, cluster
names.

## Cross-refs
- `131-internal-ip-disclosure` (IP-specific)
- `104-verbose-error-messages` · `116-technology-stack-disclosure`
- `115-information-disclosure`

## Workflow
1. **Grep responses / JS / errors for**:
   - Internal hostnames (`db.internal`, `api-prod-01.corp.local`,
     `redis.cluster.local`, `*.internal`, `*.corp`, `*.svc.cluster.local`)
   - Service names (`postgres`, `redis`, `elasticsearch`, `rabbitmq`,
     `kafka`, `mongodb`, `memcached`)
   - Ports (`:5432`, `:6379`, `:9200`, `:5672`, `:8080`, `:8081`)
   - Kubernetes DNS (`*.svc.cluster.local`, `*.namespace.svc.cluster.local`)
   - Internal URLs (`https://internal-api.corp/...`,
     `http://admin.internal:8080/...`)
2. **Error messages**:
   - Connection refused `redis.internal:6379`
   - DNS resolution failed `api-prod-01.corp.local`
   - TLS handshake failed `internal-lb.corp`
3. **JS bundle** — internal API endpoints hardcoded.
4. **HTML comments** — commented-out internal URLs.
5. **Report** — medium severity (recon → internal attack surface).
6. **Chain** — use with SSRF to hit internal services.

## Detection patterns
| Pattern | Meaning |
|---|---|
| `*.internal`, `*.corp`, `*.local` | Internal DNS |
| `*.svc.cluster.local` | Kubernetes |
| `db.internal:5432` | Internal Postgres |
| `redis.internal:6379` | Internal Redis |
| `elastic.internal:9200` | Internal ES |
| `X-Backend: api-prod-01` | Backend hostname |
| `X-Upstream: ...` | Upstream service |
| `X-Powered-By` + internal URL | Combined |

## Remediation
- Strip internal hostnames from responses.
- Custom error pages.
- Remove internal URLs from JS bundles.
- Do not include internal URLs in comments.
- Do not reflect `X-Forwarded-For`, `X-Forwarded-Host` (cross-ref
  `04`/`38`).
- Monitor for internal endpoint access attempts.

## Card
```markdown
---
skill: internal-network-information-disclosure
card: true
full: full/132-internal-network-information-disclosure.md
severity: medium
---
# Internal Network Info — Card

## Purpose
Hostnames, service names, internal URLs leaked.

## Load when
- Error shows DNS / connection error
- JS bundle has internal URLs
- Headers show internal hostnames

## Top patterns
`*.internal`, `*.corp`, `*.local`, `*.svc.cluster.local`,
`db.internal:5432`, `redis.internal:6379`

## Confirmed when
- Internal hostname in response / error / JS

## Cross-refs
- 131 internal IP · 104 verbose errors
- 116 tech stack · SSRF skill
```