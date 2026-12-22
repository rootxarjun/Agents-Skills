---
skill: improper-authentication
name: Improper Authentication Testing
version: 1.0.0
category: authentication
severity: critical
owasp: [A07:2021]
cwe: [CWE-287, CWE-306, CWE-288]
tags: [vapt, auth, logic]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints, auth_flow]
outputs: [findings.json, poc/, evidence/]
---

# Improper Authentication

## Purpose
Detect authentication logic flaws that allow access without valid
credentials — race conditions, alternate paths, trust in client-supplied
state, and state-machine abuse.

## When to Use
- Multi-step authentication flows.
- Parallel requests to auth endpoints.
- Alternate endpoints to the same resource.
- API vs web UI divergence.
- Caching layer between client and auth.
- Any flow where the app tracks state across requests.

## Preconditions & Signals
- Multi-request login flow.
- Alternate access paths (`/api/user`, `/user`, `/v1/user`, `/v2/user`).
- Caching of auth responses.
- "Remember" / "trusted device" flows.
- WebSocket / GraphQL / gRPC alternatives.
- Deprecated endpoints still mounted.
- Client-side state tracking.

## Agent Workflow
1. **Map all authentication paths** via `get_sitemap` and `get_proxy_history`.
   List every endpoint that returns user data or allows actions.
2. **Test parallel requests (race)**:
   - Send two login requests simultaneously with different credentials.
   - Observe if one succeeds due to shared state.
   - Test race in MFA verification.
3. **Test alternate paths**:
   - Same resource via different endpoints (web, API, v1, v2, GraphQL,
     WebSocket).
   - If web auth is enforced but API is not -> bypass.
   - If v2 is enforced but v1 is not -> bypass.
4. **Test auth on every method**:
   - Same path, different HTTP method (GET, POST, PUT, PATCH, DELETE).
   - Test if HEAD/OPTIONS bypasses.
5. **Test client-supplied state**:
   - `Authorization` header stripped -> still works?
   - Cookie stripped -> still works?
   - `X-Original-URL`, `X-Rewrite-URL` header overrides.
6. **Test caching**:
   - Send unauth request to a cached resource; does it return auth user's
     cached data?
   - Cache poisoning via `X-Forwarded-Host` (see `04-header-injection`).
7. **Test "trusted device" state**:
   - Cookie from an authenticated session; can it be replayed after
     logout?
   - Does it bypass MFA?
8. **Test path traversal to auth**:
   - `/api/user/../admin`
   - `/api/user/./admin`
   - `/%2e/api/admin`
9. **Test state-machine abuse**:
   - Skip step 1 (password) -> step 2 (MFA)?
   - Send step 2 first?
   - Reorder steps?
   - Reuse step 1 session for different user?
10. **Confirm** — access protected resource without valid credentials.
11. **Evidence** — request/response, protected data accessed.

## Payload Library

**Race condition**
```
Two concurrent POSTs to /login with different users.
Use Burp Repeater "Send group in parallel" or Turbo Intruder.
```

**Alternate paths**
```
/api/user
/api/v1/user
/api/v2/user
/user
/user.json
/user.xml
/graphql  (query user)
/ws  (auth in WebSocket upgrade)
```

**Method bypass**
```
GET /admin
POST /admin
PUT /admin
PATCH /admin
DELETE /admin
HEAD /admin
OPTIONS /admin
```

**Header-based bypass**
```
X-Original-URL: /admin
X-Rewrite-URL: /admin
X-Forwarded-For: 127.0.0.1
X-Forwarded-Host: localhost
X-Forwarded-Proto: https
X-Custom-IP-Authorization: 127.0.0.1
```

**Path traversal to auth**
```
/api/user/../admin
/api/user/./admin
/%2e/api/admin
/api/admin%00
/api/admin;.json
```

**State-machine abuse**
```
POST /login/step1 -> session
POST /login/step2 (skip step1) -> ?
POST /login/step2 (skip step1, send step2 body) -> ?
POST /login/step1 with user A; POST /login/step2 with user B -> ?
```

**Cookie stripping**
```
Remove Cookie header entirely -> still authenticated?
Remove Authorization header -> still authenticated?
```

**Trusted device replay**
```
1. Login with remember-me -> token
2. Logout
3. Replay token -> auto-login?
```

**Cache check**
```
1. Login as user A; request /api/me -> cached
2. Logout; request /api/me -> cached response?
```

**WebSocket auth**
```
ws://target/ws
Send auth message: {"auth":"<token>"}
Does server enforce?
```

**GraphQL auth**
```
{ "query": "{ user(id: 1) { email password } }" }
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Protected resource accessed without valid creds | Improper auth confirmed |
| Alternate endpoint bypasses auth | Confirmed |
| Race condition bypasses auth | Confirmed |
| State-machine skip works | Confirmed |
| Cache serves auth data to unauth client | Confirmed |
| Method bypass works | Confirmed |
| WebSocket/GraphQL bypasses auth | Confirmed |

## False Positives
- Resource is genuinely public.
- Endpoint returns 200 but content is an empty placeholder.
- Cache hit is from the same user (not a bypass).
- WAF blocks the probe.

## Burp MCP Hooks
- `get_sitemap` and `get_proxy_history` to enumerate all endpoints.
- `send_http1_request` for each probe (maintain and swap cookies).
- `send_http2_request` for HTTP/2 specific paths (HPACK, request smuggling
  adjacent).
- Use parallel Repeater groups via `set_active_editor_contents` for race
  tests.
- `send_burp_collaborator` for OOB verification.

## Reporting
Endpoint, bypass type, payload, evidence (protected resource accessed
without valid creds), impact (account takeover, data disclosure,
privilege escalation), CVSS (critical).

## Remediation
- Enforce auth centrally in middleware.
- Cover every endpoint and method with auth checks.
- Canonicalise paths; deny by default.
- Do not trust `X-Forwarded-*` or `X-Original-URL`.
- Use server-side state for multi-step flows.
- Rotate session ID at each privilege boundary.
- Validate all state transitions.
- Cache only public data or per-user cache keys.
- Consistent auth across web, API, GraphQL, WebSocket.
- Remove deprecated endpoints.

## Safety & Rules
- Authorized scope only.
- Do not access real user data; stop at proof.
- Use test accounts for race tests.
- Do not exfiltrate real data.
- Do not leave auth-bypassed sessions open.
- Log every request.

## References
- OWASP ASVS V2/V3
- CWE-287 / CWE-306 / CWE-288
- PortSwigger: "Authentication" research
- James Kettle: "HTTP/2" and "race condition" research