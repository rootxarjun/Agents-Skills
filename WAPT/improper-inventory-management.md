---
skill: improper-inventory-management
name: Improper Inventory Management Testing
version: 1.0.0
category: api
severity: high
owasp: [API9:2023]
cwe: [CWE-1059, CWE-200]
tags: [vapt, api, inventory, shadow, zombie, version]
mcp_tools: [send_http1_request, send_http2_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints, api_versions, environments]
outputs: [findings.json, poc/, evidence/]
---
# Improper Inventory Management (API9:2023)

## Purpose
Detect API inventory gaps — shadow APIs (undocumented), zombie APIs
(deprecated but still live), old versions still active, non-prod
environments exposed, stale debugging endpoints, forgotten beta / dev
endpoints, orphaned hosts.

## Cross-refs
- **`56-forced-browsing`** — discovery
- **`20-weak-authentication-mechanism`** — version bypass
- **`54-missing-function-level-access-control`** — authz gap on
  shadow endpoints
- **`169-api-version-disclosure`** — version endpoints
- **`110-default-server-configuration`** — default endpoints

## When to Use
- Any API with multiple versions (v1, v2, v3, latest, beta).
- Any API with `internal`, `beta`, `dev`, `test`, `staging`
  environments.
- Any API that's been around (deprecations).
- Any API exposed via CDN with multiple origins.
- Any organization with multiple API teams.

## Preconditions & Signals
- API versioning (`/v1/`, `/v2/`, `Accept: application/vnd.api.vN+json`)
- Swagger / OpenAPI exists for v1 but not v2.
- Multiple environments (`staging.`, `dev.`, `test.`, `qa.` subdomains).
- Hostname leaks (`server: api-prod-01`, `X-Backend`).
- Historical endpoints still respond.
- Documentation shows v1 deprecated.
- Multiple API doc files (`/swagger.json` + `/swagger-v2.json`).
- Old hostnames in DNS / JS / CDN.
- Different authz across versions.

## Workflow

### Phase 0 — Enumerate version / environment surfaces
1. **Version discovery** via `get_sitemap` + `get_proxy_history`:
   - `/api/v1/`, `/api/v2/`, `/api/v3/`, `/api/latest/`,
     `/api/beta/`, `/api/dev/`, `/api/internal/`, `/api/deprecated/`
   - `?version=1`, `?api-version=1`, `?apiversion=1`
   - `Accept: application/vnd.api.vN+json`
   - `X-API-Version: 1`
2. **Environment discovery**:
   - `dev.target.example`, `staging.target.example`, `test.target.example`,
     `qa.target.example`, `uat.target.example`, `preprod.target.example`,
     `internal.target.example`
   - `api-dev.target.example`, `api-staging.target.example`
   - `*.cdn.target.example`
3. **API doc discovery**:
   - `/swagger.json`, `/openapi.json`, `/swagger-v1.json`, `/swagger-v2.json`
   - `/api-docs`, `/api/v1/api-docs`, `/api/v2/api-docs`
   - `/docs`, `/api/reference`
   - `/swagger-ui.html`, `/redoc`
   - `/graphql`, `/graphiql`, `/playground`
4. **Historical / deprecated**:
   - `/api/v0/`, `/api/v0.1/`
   - `/api/legacy/`, `/api/old/`, `/api/deprecated/`
   - `/api/2019/`, `/api/2020/`
   - `/legacy/api/`
5. **Internal / debug**:
   - `/api/internal/`, `/api/debug/`, `/api/test/`, `/api/dev/`
   - `/internal/`, `/debug/`, `/test/`, `/dev/`
   - `/_internal/`, `/__internal__/`
   - `/api/admin/`, `/api/manage/`
6. **Deprecated / old hostnames**:
   - DNS lookup for `api-old`, `api-legacy`, `api-v1`, `api-backup`
   - Certificate transparency logs (crt.sh)
   - Wayback Machine (web.archive.org) — historical API endpoints
   - JS bundle comments (old URLs)

### Phase 1 — Compare authz across versions
6. **Test each version of same endpoint**:
   - `/api/v1/users/1` — authz?
   - `/api/v2/users/1` — authz?
   - `/api/v3/users/1` — authz?
   - `/api/latest/users/1` — authz?
   - `/api/beta/users/1` — authz?
7. **Look for authz drift** — v1 had auth, v2 added auth, v3 removed.
8. **Look for rate limit drift** — v2 has rate limit, v1 doesn't.
9. **Look for field disclosure drift** — v2 masks `password`, v1 doesn't
   (cross-ref 60).
10. **Confirm** — v1 bypasses an authz enforced in v2.

### Phase 2 — Test shadow endpoints
11. **Undocumented endpoints** — endpoints that respond but aren't in
    OpenAPI:
    - From JS bundle
    - From `get_proxy_history` (app's own requests)
    - From Wayback Machine
    - From GitHub repos (if public)
12. **Compare documented vs undocumented** — is authz different?
13. **Test beta / dev / internal endpoints**:
    - `/api/beta/*` — authz?
    - `/api/internal/*` — authz?
    - `/api/dev/*` — authz?
    - `/api/test/*` — authz?
14. **Confirm** — shadow endpoint returns data or allows action.

### Phase 3 — Test zombie endpoints
15. **Deprecated endpoints still live**:
    - `/api/v1/users` — v1 deprecated → still responds?
    - `/api/old/users` — old endpoint → still responds?
    - `/api/legacy/*` — legacy → still responds?
16. **Compare to current version** — zombie may lack authz / rate
    limit / newer fixes.
17. **Confirm** — zombie endpoint accepts request with old format or
    bypasses current protections.

### Phase 4 — Test environment isolation
18. **Non-prod environments** — if accessible:
    - `dev.target.example` — auth same as prod?
    - `staging.target.example` — has test data?
    - `internal.target.example` — exposes internal API?
19. **Data isolation**:
    - Does dev have test data? (Should.)
    - Does dev accept prod tokens? (Bad.)
    - Does prod accept dev tokens? (Bad.)
20. **Confirm** — dev/staging exposes weaker auth or shares data with
    prod.

### Phase 5 — Test API doc inconsistency
21. **Compare OpenAPI across versions**:
    - v1 spec: `/swagger-v1.json`
    - v2 spec: `/swagger-v2.json`
    - Compare field sets, authz requirements.
22. **Compare doc vs reality**:
    - Doc says endpoint requires admin → actually low-priv.
    - Doc says field X — actually also Y (undocumented).
    - Doc says version 1 — actually version 2.
23. **Confirm** — doc / reality mismatch is exploitable.

### Phase 6 — Test deprecated / forgotten
24. **Old API key / token acceptance**:
    - Old API version uses old key format.
    - Old tokens still accepted?
25. **Old headers accepted**:
    - `X-Old-Auth` header still accepted?
    - Basic auth on old endpoints?
26. **Old endpoints accepting old formats**:
    - v1 accepts XML (XXE!), v2 only JSON (safe).

### Phase 7 — Consolidate
27. **One finding per root cause** (e.g., "v1 endpoint still active
    without rate limit", "dev environment publicly accessible",
    "shadow endpoint missing authz").
28. **Write `findings.json`, `poc/`, `evidence/`.**

## Payload Library

**Version path enumeration**
```
/api/v0/users
/api/v0.1/users
/api/v1/users
/api/v2/users
/api/v3/users
/api/v4/users
/api/latest/users
/api/stable/users
/api/current/users
/api/beta/users
/api/alpha/users
/api/dev/users
/api/internal/users
/api/deprecated/users
/api/legacy/users
/api/old/users
/api/test/users
/api/experimental/users
/api/preview/users
/api/canary/users
/api/next/users
/api/2020/users
/api/2021/users
/api/2022/users
/api/2023/users
/api/2024/users
```

**Version query**
```
/api/users?version=1
/api/users?version=0
/api/users?version=2
/api/users?v=1
/api/users?api-version=1
/api/users?api-version=2
/api/users?apiversion=1
/api/users?api_version=1
```

**Version header**
```http
Accept: application/vnd.api+json; version=1
Accept: application/vnd.api.v1+json
Accept: application/vnd.company.v1+json
X-API-Version: 1
X-API-Version: 2
API-Version: 1
```

**Environment subdomains**
```
dev.target.example
dev-api.target.example
staging.target.example
staging-api.target.example
test.target.example
qa.target.example
uat.target.example
preprod.target.example
pre-production.target.example
internal.target.example
internal-api.target.example
api-dev.target.example
api-staging.target.example
api-test.target.example
api-internal.target.example
api-legacy.target.example
api-old.target.example
api-v1.target.example
api-v2.target.example
beta.target.example
alpha.target.example
sandbox.target.example
demo.target.example
```

**Doc discovery**
```
/swagger.json
/swagger-v1.json
/swagger-v2.json
/swagger-v3.json
/swagger.yaml
/openapi.json
/openapi-v1.json
/openapi-v2.json
/api-docs
/api-docs/v1
/api-docs/v2
/api/v1/api-docs
/api/v2/api-docs
/v1/api-docs
/v2/api-docs
/v3/api-docs
/docs
/api/docs
/api/reference
/reference
/swagger-ui.html
/swagger-ui/
/redoc
/graphql
/graphiql
/playground
/altair
```

**Internal / debug paths**
```
/api/internal/
/api/internal/users
/api/internal/config
/api/internal/health
/api/internal/metrics
/api/internal/debug
/api/debug/
/api/debug/users
/api/debug/config
/api/debug/env
/api/test/
/api/test/users
/api/dev/
/api/dev/users
/internal/
/internal/api
/internal/users
/debug
/debug/pprof
/debug/vars
/__internal__/
/_internal/
/_admin/
/__admin__/
```

**Shadow / undocumented discovery**
```
# From JS bundle
GET /static/js/main.js → grep for /api/
# From Wayback
curl "https://web.archive.org/cdx/search/cdx?url=target.example/api/*&output=json&limit=1000"
# From JS source maps
GET /static/js/main.js.map → sources → find API calls
# From frontend routes
GET /static/js/app.js → route definitions → API calls
```

**Wayback Machine**
```
https://web.archive.org/cdx/search/cdx?url=target.example/api/*&output=json&limit=1000
https://web.archive.org/web/20240101000000*/target.example/api/*
```

**Certificate transparency**
```
https://crt.sh/?q=%25.target.example
https://crt.sh/?q=target.example
```
(Enumerate all subdomains from CT logs.)

**DNS enumeration**
```
# Common prefixes
dev, staging, test, qa, uat, preprod, internal, api-dev, api-test,
api-staging, api-internal, api-legacy, api-old, api-v1, api-v2,
admin, api-admin, backend, api-backend
```

**Version authz comparison**
```bash
# Same endpoint, different versions, same low-priv session
curl -H "Cookie: session=$S" https://target/api/v1/users/1
curl -H "Cookie: session=$S" https://target/api/v2/users/1
curl -H "Cookie: session=$S" https://target/api/v3/users/1
curl -H "Cookie: session=$S" https://target/api/latest/users/1
curl -H "Cookie: session=$S" https://target/api/beta/users/1
```
(Compare response codes, body sizes, field names.)

**Version rate-limit comparison**
```bash
# Rapid requests to each version
for v in v1 v2 v3 latest; do
  echo "Version: $v"
  for i in {1..20}; do
    curl -s -o /dev/null -w "%{http_code}\n" https://target/api/$v/users
  done
done
```
(If v1 not rate limited but v2 is → bypass.)

**Version auth comparison**
```bash
# No auth
curl https://target/api/v1/users
curl https://target/api/v2/users
# If v1 returns 200 → bypass
```

**Environment auth comparison**
```bash
# Prod token on dev
curl -H "Authorization: Bearer $PROD_TOKEN" https://dev.target.example/api/me
# If 200 → shared secrets (bad)
```

**Data isolation test**
```bash
# Dev data vs prod data
curl https://dev.target.example/api/users
curl https://target.example/api/users
# If dev has prod data → critical
```

**Shadow endpoint test**
```bash
# Undocumented endpoint from JS
curl -H "Cookie: session=$S" https://target/api/internal/admin/users
# If 200 → shadow with data
```

**Zombie endpoint test**
```bash
# Deprecated endpoint still live
curl -H "Cookie: session=$S" https://target/api/v1/users
# If 200 (with weaker authz) → zombie
```

**Old format accepted**
```bash
# v1 accepts XML
curl -X POST https://target/api/v1/users \
  -H "Content-Type: application/xml" \
  -d '<user><name>x</name></user>'
# If 200 → old format accepted → XXE (cross-ref 01)
```

**Old auth header accepted**
```bash
curl -H "X-Old-Auth: old-token" https://target/api/v1/users
curl -H "X-Auth-Token: old-token" https://target/api/v1/users
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| v1 authz weaker than v2 | Version bypass |
| v1 no rate limit | Version rate limit bypass |
| `/api/beta/` responds | Shadow endpoint |
| `/api/internal/` responds | Shadow / debug |
| `/api/dev/` responds | Shadow |
| `dev.target.example` accessible | Non-prod exposed |
| Dev has prod data | Data isolation failure |
| Prod token works on dev | Shared secrets |
| `/swagger-v1.json` for deprecated v1 | Zombie doc |
| Old endpoint still 200 | Zombie API |
| Old format (XML) accepted | Zombie format (XXE) |

## False Positives
- All versions have same authz (correct).
- Only one version exists (N/A).
- Non-prod env not accessible from public (correct — no finding).
- Dev has test data only (correct).
- Prod token not accepted on dev (correct).
- WAF blocks internal paths.

## Burp MCP Hooks
- `get_sitemap` + `get_proxy_history` for version discovery.
- `send_http1_request` for each version / env.
- `set_active_editor_contents` for Repeater to compare.
- `url_encode` for query params.

## Reporting
Inventory gap (shadow / zombie / old version / env), endpoints,
evidence, impact (data disclosure, authz bypass, rate limit bypass),
CVSS.

## Remediation
- **Inventory all APIs** — documented, active, deprecated, versions,
  environments.
- **Retire old versions** — actually remove; don't just mark deprecated.
- **Retire old environments** — dev / staging not accessible publicly.
- **Consistent authz across versions** — no drift.
- **Consistent rate limits**.
- **Same field masking** across versions.
- **Remove internal / debug endpoints** from prod.
- **DNS hygiene** — remove old subdomains, wildcard DNS.
- **API doc** — always current; mark deprecated with sunset date.
- **API gateway** — central authz; no per-service divergence.
- **Log & monitor** — alert on requests to old versions.
- **Auto-test** — version parity in CI.
- **Certificate transparency** — monitor for new subdomains.
- **Wayback / GitHub** — scan for leaked old URLs.

## Safety & Rules
- Authorized scope only.
- **Use test account.**
- **Do not** access other users' data via old version.
- **Do not** exfiltrate data from non-prod environments.
- **Do not** check-inject old format unless safe.
- **Do not** use old versions for real actions (delete, modify).
- Stop at proof.
- Log every request.

## References
- OWASP API Security Top 10 2023: API9
- CWE-1059 / CWE-200
- OWASP: "API Inventory Management"
- "Shadow API" research

## Card

```markdown
---
skill: improper-inventory-management
card: true
full: full/172-improper-inventory-management.md
severity: high
---
# Improper Inventory Management — Card

## Purpose
API9:2023 — shadow / zombie / old versions / non-prod environments.

## Load when
- Multiple versions (`v1`, `v2`, `latest`, `beta`)
- Multiple environments (`dev.`, `staging.`, `test.`)
- API docs exist for one version
- Old endpoints still live

## Signals
- `/api/v1/` responds, `/api/v2/` exists
- `/api/beta/`, `/api/internal/`, `/api/dev/` respond
- `dev.target.example` accessible
- Old format (XML) accepted
- Old auth header accepted
- Swagger v1 exists but v2 undocumented
- Wayback has old endpoints

## Top payloads
| Category | Payload |
|---|---|
| Version paths | `/api/v1/`, `/api/v2/`, `/api/v3/`, `/api/latest/`, `/api/beta/` |
| Version query | `?version=1`, `?api-version=1` |
| Version header | `Accept: application/vnd.api.v1+json` |
| Env subdomain | `dev.`, `staging.`, `test.`, `qa.`, `internal.` |
| Internal | `/api/internal/`, `/api/debug/`, `/api/dev/` |
| Wayback | `web.archive.org/cdx/search/cdx?url=target/*` |
| CT logs | `crt.sh/?q=%25.target.example` |

## Comparison tests
- Same endpoint, low-priv session, all versions → find authz drift
- Rate limit per version → find v1 with no limit
- Field masking per version → find v1 leaking password
- Old format accepted → XXE via XML

## MCP tools
`send_http1_request`, `set_active_editor_contents`, `get_sitemap`,
`get_proxy_history`.

## Confirmed when
- Old version bypasses authz / rate limit / field masking
- Shadow endpoint returns data
- Non-prod env accessible
- Old endpoint still live

## Cross-refs
- 56 forced browsing · 20 authz bypass
- 54 missing authz · 110 default config
- 169 version disclosure
```