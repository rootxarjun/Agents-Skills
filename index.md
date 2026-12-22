# VAPT Skills Index

Compact catalog (route with `shortlist.py`, do NOT open every skill file).

```
cd /home/kali/Desktop
python3 shortlist.py "wordpress php jwt admin panel" --top 6
python3 shortlist.py --category injection --top 8
```

Flags: **[O]** orchestrator (entry point for the category) Â· **[-> name]** stub, load `name.md` instead Â· skills dir: `/home/kali/Agents-Skills`

Total: 166 skills.

## authentication (12)

- `authentication-bypass.md` Â· critical **[O]** â€” auth, bypass
- `authentication-logic-flaws.md` Â· critical â€” auth, logic, bypass
- `credential-stuffing.md` Â· high â€” auth, credential-stuffing, brute-force, breach
- `improper-authentication.md` Â· critical â€” auth, logic
- `insecure-remember-me.md` Â· high â€” auth, remember-me, session
- `mfa-bypass.md` Â· critical â€” auth, mfa, bypass
- `missing-account-lockout.md` Â· medium â€” auth, lockout
- `password-reset-token-leakage.md` Â· high â€” auth, token, leakage
- `session-fixation.md` Â· high â€” auth, session, fixation, cookie
- `username-enumeration.md` Â· medium â€” auth, enumeration
- `weak-authentication-mechanism.md` Â· critical â€” auth, mechanism
- `weak-password-policy.md` Â· medium â€” auth, password-policy

## session (11)

- `insecure-session-cookies.md` Â· high **[O]** â€” session, cookie
- `jwt-misconfiguration.md` Â· critical **[O]** â€” session, jwt
- `session-hijacking.md` Â· critical **[O]** â€” session, hijacking
- `csrf-hunter.md` â€” 
- `insecure-token-storage.md` Â· high â€” session, token, storage, localstorage, cookie
- `missing-httponly-flag.md` Â· high â€” session, cookie, httponly, xss
- `missing-secure-flag.md` Â· high â€” session, cookie, secure, tls
- `refresh-token-mismanagement.md` Â· high â€” session, refresh-token, rotation, revocation
- `session-not-invalidated-after-password-change.md` Â· high â€” session, password-change, session-invalidation
- `session-token-leakage.md` Â· high â€” session, leakage, referer, xss, logs
- `weak-jwt-signing-configuration.md` Â· critical â€” session, jwt, alg-none, confusion, weak-secret

## authorization (10)

- `privilege-escalation.md` Â· critical **[O]** â€” authz, privilege-escalation
- `broken-object-property-level-authorization.md` Â· high â€” authz, bopla, field-level, api
- `horizontal-privilege-escalation.md` Â· critical â€” authz, idor, horizontal, cross-user
- `idor-bola.md` â€” 
- `insecure-direct-url-access.md` Â· high â€” authz, direct-url, hidden-route
- `mass-assignment.md` Â· high â€” authz, mass-assignment, over-posting, api
- `missing-function-level-access-control.md` Â· critical â€” authz, function-level, missing-authz
- `multi-tenant-isolation-failure.md` Â· critical â€” authz, multi-tenant, tenant, isolation
- `parameter-based-authorization-bypass.md` Â· high â€” authz, parameter, role, idor
- `vertical-privilege-escalation.md` Â· critical â€” authz, privilege, role, vertical

## injection (30)

- `blind-sql-injection.md` Â· critical â€” injection, sqli, blind
- `boolean-based-sql-injection.md` Â· critical â€” injection, sqli, boolean, blind
- `code-injection.md` Â· critical â€” injection, code, eval, rce
- `crlf-injection.md` Â· medium-high â€” injection, crlf, header, encoding
- `css-injection.md` Â· medium â€” injection, css, client-side, exfil
- `expression-language-injection.md` Â· critical â€” injection, el, spel, ognl, jsp, template
- `html-injection.md` Â· medium â€” injection, html, client-side
- `http-header-injection-v2.md` Â· medium-high â€” injection, header, host-header, cache, xff, log4shell
- `http-request-smuggling.md` Â· critical â€” smuggling, h2, te-cl, cl-te, desync
- `http-response-splitting.md` Â· high â€” injection, crlf, response-splitting, cache-poisoning
- `insecure-deserialization.md` Â· critical â€” deserialization, rce, java, php, python, dotnet, ruby, node
- `javascript-injection.md` Â· high â€” injection, javascript, client-side, eval
- `ldap-injection.md` Â· high â€” injection, ldap, directory, ad
- `local-code-execution.md` Â· high â€” js, client-side, code-execution, local
- `log-injection.md` Â· medium â€” injection, log, log-forging
- `nosql-injection-v2.md` Â· high â€” injection, nosql, mongodb, couchdb, redis, cassandra, graphq
- `open-redirect.md` Â· medium â€” redirect, open-redirect, phishing, oauth
- `ORM Injection Testing.md` Â· high â€” injection, orm, hql, jpql, activerecord
- `os-command-injection.md` Â· critical â€” injection, rce, command
- `RCE via SQLi.md` â€” 
- `remote-code-execution.md` Â· critical â€” rce, consolidator, outcome
- `sql-injection.md` Â· critical â€” injection, sqli, blind-sqli, time-based, error-based, union-
- `ssi-injection.md` Â· high â€” injection, ssi, include, rce
- `ssrf-hunter.md` â€” 
- `ssti-hunter.md` â€” 
- `time-based-sql-injection.md` Â· critical â€” injection, sqli, time-based, blind
- `union-based-sql-injection.md` Â· critical â€” injection, sqli, union
- `unsafe-reflection.md` Â· critical â€” reflection, rce, java, python, dotnet, php, ruby, node
- `xml-injection.md` Â· high â€” injection, xml, xxe, parser
- `XPath Injection Testing.md` Â· high â€” injection, xpath, xml

## xss (6)

- `blind-xss.md` Â· high â€” xss, blind, oob, stored
- `dom-xss.md` Â· high â€” xss, dom, client-side, javascript
- `mutation-xss.md` Â· high â€” xss, mxss, dom, parser, sanitizer-bypass
- `reflected-xss.md` Â· high â€” xss, reflected, client-side
- `self-xss.md` Â· low â€” xss, self-xss, social-engineering
- `stored-xss.md` Â· critical â€” xss, stored, persistent, client-side

## client-side (6)

- `clickjacking.md` Â· medium-high â€” clickjacking, iframe, ui-redress
- `cors-misconfiguration.md` Â· high â€” cors, cross-origin, headers
- `cross-site-script-inclusion.md` Â· high â€” xssi, cors, jsonp, script-inclusion
- `cross-site-websocket-hijacking.md` Â· high â€” websocket, cswsh, cors, cross-origin
- `iframe-clickjacking-hunter.md` â€” 
- `ui-redressing.md` Â· medium-high â€” ui-redress, clickjacking, tabnabbing, overlay

## api (18)

- `api-key-leakage.md` Â· critical **[-> api-key-exposure]** â€” api, api-key, disclosure, redirect
- `api-rate-limiting-issues.md` Â· medium **[-> brute-force-protection-bypass]** â€” api, rate-limit, redirect
- `api-token-leakage.md` Â· high **[-> session-token-leakage]** â€” api, token, disclosure, redirect
- `api-version-disclosure.md` Â· low **[-> version-disclosure]** â€” api, version, disclosure, redirect
- `bfla.md` Â· critical **[-> missing-function-level-access-control]** â€” api, authz, bfla, redirect
- `bopla.md` Â· high **[-> broken-object-property-level-authorization]** â€” api, authz, bopla, redirect
- `excessive-data-exposure.md` Â· high **[-> broken-object-property-level-authorization]** â€” api, bopla, redirect
- `improper-api-authentication.md` Â· critical **[-> weak-authentication-mechanism]** â€” api, auth, redirect
- `improper-input-validation.md` Â· high **[-> authentication-logic-flaws]** â€” api, validation, redirect
- `improper-inventory-management.md` Â· high â€” api, inventory, shadow, zombie, version
- `insecure-api-caching.md` Â· high â€” api, cache, cdn, misconfig
- `missing-api-authentication.md` Â· critical **[-> missing-function-level-access-control]** â€” api, auth, redirect
- `rest-api-misconfiguration.md` Â· medium â€” api, rest, misconfig
- `unrestricted-resource-consumption.md` Â· high â€” api, dos, resource, quota, rate-limit
- `unsafe-api-consumption.md` Â· high â€” api, ssrf, third-party, trust, redirect
- `weak-api-authorization.md` Â· critical **[-> privilege-escalation]** â€” api, authz, redirect
- `websocket-authentication-issues.md` Â· high **[-> cross-site-websocket-hijacking]** â€” websocket, auth, redirect
- `websocket-authorization-issues.md` Â· high â€” websocket, authz, per-message

## file (14)

- `malicious-file-upload.md` Â· critical **[O]** â€” file, upload, malicious
- `path-traversal.md` Â· high **[O]** â€” file, traversal
- `unrestricted-file-upload.md` Â· critical **[O]** â€” file, upload
- `arbitrary-file-read.md` Â· high â€” file, read, traversal, outcome
- `arbitrary-file-write.md` Â· critical â€” file, write, traversal, rce
- `directory-traversal.md` Â· high â€” file, traversal, directory
- `file-extension-validation-bypass.md` Â· critical â€” file, upload, extension, bypass
- `insecure-file-download.md` Â· high â€” file, download, idor, traversal
- `insecure-file-permissions.md` Â· high â€” file, permissions, upload, unix
- `local-file-inclusion.md` Â· critical â€” file, lfi, include, rce
- `mime-type-validation-bypass.md` Â· high â€” file, upload, mime, magic-bytes, bypass
- `remote-file-inclusion.md` Â· critical â€” file, rfi, include, rce, oob
- `sensitive-file-exposure.md` Â· high â€” file, exposure, disclosure, sensitive
- `zip-slip.md` Â· critical â€” file, zip, extraction, traversal, rce

## logic (20)

- `account-takeover-through-logic-flaws.md` Â· critical â€” logic, ato, takeover, chain
- `business-logic-vulnerabilities.md` Â· high â€” logic, business-logic, workflow, price, coupon
- `coupon-abuse.md` Â· high â€” logic, coupon, consolidator
- `discount-manipulation.md` Â· high â€” logic, discount, consolidator
- `duplicate-transaction.md` Â· high â€” logic, duplicate, transaction, idempotency
- `email-verification-bypass.md` Â· medium â€” logic, email, verification, bypass
- `insufficient-transaction-validation.md` Â· high â€” logic, transaction, validation
- `inventory-manipulation.md` Â· high â€” logic, inventory, stock, consolidator
- `negative-quantity-manipulation.md` Â· high â€” logic, quantity, consolidator
- `order-manipulation.md` Â· high â€” logic, order, consolidator
- `otp-validation-logic-flaws.md` Â· high â€” otp, mfa, validation, logic
- `payment-bypass.md` Â· critical â€” logic, payment, consolidator
- `payment-verification-bypass.md` Â· critical â€” logic, payment, verification, webhook
- `price-manipulation.md` Â· high â€” logic, price, consolidator
- `race-condition.md` Â· high â€” race, consolidator, duplicate
- `race-conditions.md` Â· high â€” race, toctou, concurrency, single-packet, last-byte-sync
- `rate-limit-bypass.md` Â· medium â€” rate-limit, bypass, consolidator, duplicate
- `refund-abuse.md` Â· high â€” logic, refund, consolidator
- `transaction-replay.md` Â· high â€” logic, replay, transaction, idempotency
- `workflow-bypass.md` Â· high â€” logic, workflow, consolidator

## misconfig (39)

- `default-server-configuration.md` Â· medium **[O]** â€” misconfig, defaults
- `information-disclosure.md` Â· medium **[O]** â€” disclosure, information
- `insecure-tls-configuration.md` Â· medium-high **[O]** â€” tls, ssl, misconfig
- `missing-security-headers.md` Â· medium **[O]** â€” headers, misconfig
- `sensitive-information-exposure.md` Â· high **[O]** â€” disclosure
- `api-key-exposure.md` Â· critical â€” disclosure, api-key, secret
- `backup-database-exposure.md` Â· critical â€” disclosure, backup, database, consolidator
- `database-credential-exposure.md` Â· critical â€” disclosure, database, credentials
- `debug-mode-enabled.md` Â· high â€” debug, disclosure, rce
- `default-application-credentials.md` Â· critical â€” default-creds, consolidator
- `directory-listing-enabled.md` Â· low-medium â€” misconfig, directory-listing
- `email-address-disclosure.md` Â· medium â€” disclosure, email, pii, enumeration
- `exposed-admin-panel.md` Â· high â€” admin, exposure, consolidator
- `exposed-backup-files.md` Â· high â€” backup, exposure, consolidator
- `exposed-configuration-files.md` Â· high â€” config, exposure, consolidator
- `exposed-environment-files.md` Â· critical â€” env, disclosure, consolidator
- `exposed-git-repository.md` Â· high â€” git, disclosure, consolidator
- `improper-cache-control.md` Â· medium â€” cache, headers, misconfig
- `insecure-http-methods.md` Â· medium-high â€” http-methods, dangerous, consolidator
- `internal-ip-disclosure.md` Â· low-medium â€” disclosure, internal-ip, network
- `internal-network-information-disclosure.md` Â· medium â€” disclosure, network, topology
- `metadata-exposure.md` Â· low-medium â€” disclosure, metadata, exif
- `missing-csp.md` Â· medium â€” headers, csp, misconfig
- `missing-hsts.md` Â· medium â€” headers, hsts, tls, misconfig
- `missing-https-enforcement.md` Â· medium â€” https, redirect, tls
- `password-disclosure.md` Â· critical â€” disclosure, password, hash
- `predictable-resource-identifiers.md` Â· high â€” disclosure, predictable, idor, enumeration
- `secret-key-exposure.md` Â· critical â€” disclosure, secret, hmac, jwt-secret
- `sensitive-data-in-browser-cache.md` Â· medium â€” cache, browser, back-button
- `source-code-disclosure.md` Â· high â€” source, disclosure, consolidator
- `source-map-exposure.md` Â· medium â€” disclosure, source-map, consolidator
- `stack-trace-disclosure.md` Â· low-medium â€” disclosure, stack-trace, consolidator
- `technology-stack-disclosure.md` Â· low â€” disclosure, tech-stack, fingerprint
- `unnecessary-http-methods-enabled.md` Â· low-medium â€” http-methods, misconfig
- `user-id-disclosure.md` Â· low-medium â€” disclosure, user-id, enumeration, pii
- `verbose-error-messages.md` Â· medium â€” error, disclosure, stack-trace
- `version-disclosure.md` Â· low â€” disclosure, version, banner
- `weak-cipher-suites.md` Â· medium â€” tls, ciphers, ssl
- `weak-ssl-tls-protocols.md` Â· medium â€” tls, protocols, ssl