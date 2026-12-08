# URnetwork Sanitized API Fixtures

This directory holds **sanitized API fixtures** from URnetwork used to verify ProxyBridge's response decoders, error normalization, HTTP-200-with-error detection, and `intent -> sent -> confirmed` reconciliation logic in offline `httptest` suites.

> [!CAUTION]
> All fixtures MUST strictly follow [REDACTION_RULES.md](file:///data/data/com.termux/files/home/proxybridge/tests/fixtures/REDACTION_RULES.md). Never commit real JWTs, `urn_...` API keys, proxy passwords, real UUIDs, or unredacted device names.

---

## 1. Committed Sanitized Fixtures (M2)

| Filename | Track | Purpose |
| --- | --- | --- |
| `clients_list.json` | Operator API | `GET /network/clients` response with dummy UUIDs and correlation tag in `description` |
| `proxies_list_free.json` | Hosted Proxy | `GET /network/proxies` response with `plan.pro=false` and `plan.pro_features_enforced=true` |
| `api_keys_list.json` | Operator API | `GET /account/api-keys` response with dummy UUID and redacted key name |
| `error_200.json` | Operator API / Hosted Proxy | HTTP 200 application-level `{"error":{"message":...}}` failure envelope |

---

## 2. Capture & Sanitization Workflow for Additional Fixtures

1. **Authorize Capture:** Run requests against your own authorized URnetwork account in a private scratch path outside the repository (never inside `tests/`).
2. **Apply Redaction Rules:** Scrub all tokens, proxy URLs, emails, IPs, device names, and real UUIDs (`00000000-0000-0000-0000-000000000001`, etc.) per [REDACTION_RULES.md](file:///data/data/com.termux/files/home/proxybridge/tests/fixtures/REDACTION_RULES.md).
3. **Verify Clean Scan:** Run the grep/secret check across `tests/fixtures/` and confirm zero real tokens or UUIDs exist before staging files.
4. **Update Source Matrix:** Record verified numeric quotas or limits in [LIMITS-AND-SOURCES.md](file:///data/data/com.termux/files/home/proxybridge/docs/LIMITS-AND-SOURCES.md).
