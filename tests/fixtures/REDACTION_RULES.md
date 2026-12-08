# Fixture Redaction Rules & Security Checklist

All test fixtures committed under `tests/fixtures/` MUST be **100% free of real credentials, personal identifiers, and live infrastructure secrets**.

---

## 1. Mandatory Redaction Rules

When sanitizing a live API response or terminal capture before saving under `tests/fixtures/`:

1. **Preserve Structure, Replace Values:**
   - Keep **exact** JSON key names, nesting, value types (string/number/boolean/array/null), enum strings, and error object layouts intact.
   - Replace sensitive scalar values with deterministic placeholders so contract parsers and canary tests remain realistic.
2. **Required Deterministic Placeholders:**

| Sensitive Field Type | Required Replacement | Notes |
| --- | --- | --- |
| JWT / Bearer access or refresh token | `REDACTED_JWT_TOKEN` | Never keep even expired real JWT header/payload/signature! |
| API key / Operator secret | `REDACTED_API_KEY` | Also strip `Authorization`, `X-API-Key`, `Cookie`, `Set-Cookie` HTTP headers. |
| Proxy username / password | `REDACTED_PROXY_USER` / `REDACTED_PROXY_PASS` | Applies both to standalone fields and `scheme://user:pass@host:port` URLs. |
| WireGuard private / preshared key | `REDACTED_WG_PRIVATE_KEY` / `REDACTED_WG_PSK` | Public keys only if tied to test fixture; prefer `REDACTED_WG_PUBLIC_KEY`. |
| Email address | `user@example.invalid` | Always use `.invalid` TLD (RFC 2606). |
| Phone number / billing / user PII | `REDACTED_PII` | Includes names, payment IDs, device hardware IDs. |
| Real client / residential / home IP | `198.51.100.10` or `2001:db8::10` | Use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 3849 (`2001:db8::/32`). |
| Real account / client / proxy UUIDs | `00000000-0000-4000-8000-000000000001` | Increment suffix (`...0002`, `...0003`) consistently within a fixture set. |

3. **Keep HTTP Status & Error Envelopes Intact:**
   - If the server returned **HTTP 200** with an application `"error"` field, preserve that exact status code and `"error"` structure in the fixture metadata and JSON body (redacting only any embedded tokens/IPs inside the message).

---

## 2. Pre-Commit Redaction Verification Checklist

Before committing any file in `tests/fixtures/`:

- [ ] No `eyJ...` JWT strings anywhere in headers, JSON bodies, or metadata.
- [ ] No `Authorization:`, `Proxy-Authorization:`, `Cookie:`, or `Set-Cookie:` header values left unredacted.
- [ ] No `http://user:pass@` or `socks5://user:pass@` credential URLs anywhere.
- [ ] No real email addresses (only `*@example.invalid` if field is required).
- [ ] No real non-RFC5737 client/home IP addresses.
- [ ] No WireGuard private keys (`44`-char Base64 key strings representing real keys).
- [ ] Grep scan passed with zero matches on the fixture directory:
  ```bash
  rg -n -i "(eyJ[A-Za-z0-9_-]{10,}|Bearer [A-Za-z0-9._-]+|Basic [A-Za-z0-9+/=]{8,}|-----BEGIN|Authorization:|Set-Cookie:|://[^/:@]+:[^/@]+@)" tests/fixtures/
  ```
