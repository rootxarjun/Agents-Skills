---
skill: insecure-direct-url-access
name: Insecure Direct URL Access Testing
version: 1.0.0
category: authorization
severity: high
owasp: [A01:2021]
cwe: [CWE-639, CWE-285]
tags: [vapt, authz, direct-url, hidden-route]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, set_active_editor_contents]
inputs: [target, endpoints, low_priv_account, protected_paths]
outputs: [findings.json, poc/, evidence/]
---

# Insecure Direct URL Access

## Purpose
Detect cases where a protected URL/route is accessible directly
(bypassing UI navigation) — server relies on UI hiding, not authz.

## When to Use
- SPAs with client-side routing (React Router, Vue Router, Angular
  Router).
- Admin panels.
- Multi-page apps with hidden pages (not linked from menu).
- API endpoints (URLs discovered from JS).
- Any URL the UI hides from certain roles.

## Preconditions & Signals
- Client-side route guards only.
- Backend doesn't enforce authz on the route.
- API endpoints the UI calls only for privileged users.
- Hidden pages (`/admin`, `/settings/advanced`, `/internal`).
- Routes visible in JS source.

## Agent Workflow
1. **Enumerate routes**:
   - From UI navigation (visible routes)
   - From JS files (search for route definitions: `path:`, `route:`,
     `/admin`, etc.)
   - From sitemap (`get_sitemap`)
   - From JS bundles (React Router, Vue Router, Angular routes)
   - From OpenAPI / Swagger
   - From proxy history
2. **Identify hidden routes** — routes not linked from UI for
   low-priv users.
3. **Test direct access** — as low-priv user, navigate directly to
   each hidden route.
   - Does the page render?
   - Does the page load data?
   - Can the user perform actions?
4. **Test API endpoints** — as low-priv user, call the API directly
   with the low-priv token.
   - Does the API return 200?
   - Does it return restricted data?
   - Can it perform the action?
5. **Test role-based routes**:
   - `/admin`, `/admin/*`
   - `/settings/advanced`
   - `/users/manage`
   - `/billing/admin`
   - `/audit`
   - `/internal`, `/internal/*`
   - `/debug`, `/debug/*`
6. **Test route guard bypass**:
   - Direct URL navigation bypasses client-side route guard?
   - API call bypasses client-side route guard?
   - Is route guard purely client-side?
7. **Test role manipulation**:
   - Modify role in localStorage/sessionStorage/JWT.
   - Navigate to hidden route.
8. **Confirm** — low-priv accesses hidden route or API.
9. **Evidence** — low-priv session, direct URL, response.

## Payload Library

**Common hidden routes**
```
/admin
/admin/
/admin/users
/admin/settings
/admin/audit
/admin/billing
/admin/logs
/admin/dashboard
/admin/export
/admin/import
/administrator
/settings
/settings/advanced
/settings/admin
/settings/security
/settings/billing
/users
/users/manage
/users/admin
/users/create
/users/import
/billing
/billing/admin
/billing/invoices
/audit
/audit/log
/internal
/internal/users
/internal/config
/internal/health
/debug
/debug/users
/debug/config
/debug/logs
/test
/dev
/staging
/console
/terminal
/actuator
/actuator/env
/actuator/health
/actuator/metrics
/actuator/mappings
/actuator/beans
/actuator/heapdump
/actuator/threaddump
/swagger-ui.html
/swagger.json
/api-docs
/openapi.json
/graphql
/graphiql
/playground
```

**Client-side route definitions (JS search)**
```javascript
// React Router
<Route path="/admin" component={AdminPanel} />
<Route path="/admin/users" element={<AdminUsers />} />
// Or route config:
{ path: '/admin', element: <Admin />, guard: isAdmin }

// Vue Router
{ path: '/admin', component: Admin, meta: { role: 'admin' } }

// Angular Router
{ path: 'admin', component: AdminComponent, canActivate: [AdminGuard] }
```

**Direct URL access — SPA**
```
https://target.example/admin
https://target.example/admin/users
https://target.example/settings/advanced
```
As low-priv user. Does the SPA render the admin page? Does it load data
from admin APIs?

**Direct URL access — MPA**
```
https://target.example/admin
https://target.example/admin/users.php
https://target.example/admin/dashboard.jsp
```
As low-priv user. Does the page render?

**API direct access — with low-priv token**
```http
GET /api/admin/users HTTP/1.1
Authorization: Bearer <LOW_PRIV_JWT>
```
(If 200 → missing function-level authz.)

**API direct access — without auth**
```http
GET /api/admin/users HTTP/1.1
```
(If 200 → authN missing.)

**Route guard bypass — client-side route guard only**
```
1. Login as low-priv.
2. Open DevTools console.
3. Navigate directly: window.location = '/admin'
4. Observe: route guard checks local role; if local role is
   user, guard may redirect. But if guard is client-side only,
   the API calls from the admin page may still succeed.
5. Test: fetch('/api/admin/users') from console as low-priv.
```

**Route guard bypass — localStorage manipulation**
```javascript
localStorage.setItem('role', 'admin');
localStorage.setItem('isAdmin', 'true');
localStorage.setItem('user', JSON.stringify({...user, role: 'admin'}));
location = '/admin';
```
(If client-side route guard trusts localStorage → bypass.)

**Route guard bypass — JWT manipulation**
```
(Decode JWT, modify role claim to "admin", re-encode, set cookie)
(Cross-ref 20-weak-authentication-mechanism)
```

**Route guard bypass — query param**
```
/admin?role=admin
/admin?isAdmin=true
/admin?debug=1
```

**Route guard bypass — referer**
```http
Referer: https://target.example/admin
```

**Route guard bypass — history manipulation**
```
history.pushState({}, '', '/admin')
```
(Client-side route guard may not re-check on pushState.)

**Route guard bypass — browser back/forward**
```
1. Admin logs out.
2. Browser back → does admin page still render from cache?
```
(Cross-ref `49-improper-logout`.)

**Route guard bypass — direct API call from console**
```javascript
fetch('/api/admin/users', {
  credentials: 'include',
  headers: {'Authorization': 'Bearer ' + localStorage.getItem('token')}
}).then(r => r.text()).then(console.log);
```
(If 200 → API lacks authz.)

**Route guard bypass — iframe**
```html
<iframe src="https://target.example/admin"></iframe>
```
(If iframe loads admin page → direct URL access.)

**Route guard bypass — fetch from service worker**
```
(If SW is registered and doesn't enforce authz)
```

**Hidden route discovery — JS bundle parsing**
```bash
# Extract routes from JS bundle
grep -oE 'path:\s*["'\''][^"'\'']+' bundle.js | sort -u
grep -oE '"/[a-z][a-z0-9/_-]+"' bundle.js | sort -u
grep -oE 'component:\s*\w+' bundle.js | sort -u
```

**Hidden route discovery — source map**
```bash
# If source maps are served
curl https://target.example/static/js/main.js.map
# Parse map for original sources, routes
```

**Hidden route discovery — React Router dev tools**
```
# If React DevTools enabled, inspect router
# Look at current route, available routes
```

**Hidden route discovery — Angular route config**
```
# Search for Routes array in main.js
# Or use ng.probe in console (dev mode)
```

**Hidden route discovery — Vue dev tools**
```
# Vue DevTools shows router routes
```

**Hidden route discovery — robots.txt / sitemap.xml**
```
GET /robots.txt
GET /sitemap.xml
GET /sitemap_index.xml
```
(May list hidden routes.)

**Hidden route discovery — HTTP OPTIONS**
```http
OPTIONS /api/admin/users HTTP/1.1
```
(May list allowed methods — reveals endpoint exists.)

**Hidden route discovery — `TRACE` / `TRACK`**
```http
TRACE /admin HTTP/1.1
```

**Hidden route discovery — error-based**
```http
GET /admin HTTP/1.1
GET /doesnotexist HTTP/1.1
```
(Different error messages → route exists vs not.)

## Detection & Validation
| Signal | Meaning |
|---|---|
| Hidden route renders for low-priv | Direct URL access confirmed |
| Hidden route loads data for low-priv | Confirmed |
| Hidden route action succeeds for low-priv | Confirmed, high impact |
| API returns 200 for low-priv | Missing function-level authz |
| Route guard bypass via localStorage | Client-side guard bypass |
| Route guard bypass via JWT | Client-side guard bypass |
| Route guard bypass via history.pushState | Client-side guard bypass |
| Route guard bypass via iframe | Direct URL access confirmed |

## False Positives
- Route renders but redirects to login / 403 page.
- Route renders but API returns 403.
- Route renders but data is empty / placeholder.
- Route is genuinely accessible to low-priv.
- WAF blocks the request.
- Client-side guard checks server, which rejects.
- Route renders but is a 404 page (not found, not hidden).

## Burp MCP Hooks
- `get_sitemap` + `get_proxy_history` to enumerate routes and API
  endpoints.
- For JS bundle analysis, download via `send_http1_request` and grep
  for route patterns.
- `send_http1_request` for direct URL access with low-priv session.
- `set_active_editor_contents` for Repeater to test API calls.
- For SPA routes, note that Burp sees only the HTML shell — test the
  API calls the SPA makes.
- Use the browser (via proxy) to navigate and capture XHRs.

## Reporting
Route, low-priv session, direct URL access evidence, API call evidence,
impact (unauthorized access, data disclosure, action on behalf of user),
CVSS.

## Remediation
- Enforce authz server-side on every API endpoint.
- Client-side route guards are NOT a security boundary — they are UX.
- API calls from privileged UI must require privileged token.
- Do not trust client-side role / localStorage / JWT without server
  verification.
- Server must validate role for every privileged action.
- Remove debug / internal routes from production.
- Return 403 for insufficient privilege.
- Use middleware for authz.
- Log and alert on unauthorized route access.
- For SPA, ensure API endpoints enforce authz independently.

## Safety & Rules
- Authorized scope only.
- Use provided test accounts.
- Do not modify real data.
- Stop at proof.
- Clean up test artifacts.
- Log every request.

## References
- OWASP ASVS V4.1.3
- CWE-639 / CWE-285
- OWASP Top 10 A01:2021
- "Breaking the client-side route guard" research
- PortSwigger: "Access control"