# URnetwork Limits, Capabilities & Verification Sources

> [!IMPORTANT]
> **Strict Zero-Fabrication Policy:** ProxyBridge does NOT assume, extrapolate, or hardcode unverified URnetwork quotas, concurrency caps, endpoints, or JSON schemas. Verified protocol/endpoint rules cite official `ur.io` documentation; still-unverified numeric limits remain marked **`UNVERIFIED_NEEDS_SOURCE`** with `Source URL` set to **`TBD`**.

---

## 1. URnetwork Plan Limits & Entitlements Matrix

| Category | Item / Parameter | Track | Verified Value | Verification Method Needed | Source URL |
| --- | --- | --- | --- | --- | --- |
| **Account Plans** | Available tier names & Pro enforcement flags (`plan.pro`, `plan.pro_features_enforced`) | Account / Hosted Proxy | `plan.pro` (`bool`) and `plan.pro_features_enforced` (`bool`) returned by `GET /network/proxies` | Verified from `ur.io` docs & API schema | `https://ur.io/docs/api`, `https://ur.io/docs/hosted-proxies` |
| **Data Quotas** | Free tier numeric data quota & reset window | Account / Hosted Proxy / SDK | `UNVERIFIED_NEEDS_SOURCE` | Inspect official `ur.io` pricing/docs page + live account usage capture | `TBD` |
| **Data Quotas** | Paid / Pro tier monthly/daily numeric data quota & rollover/pack rules | Account / Hosted Proxy / SDK | `UNVERIFIED_NEEDS_SOURCE` | Inspect official `ur.io` pricing/docs page + live account usage capture | `TBD` |
| **Quota Behavior** | Over-quota enforcement (hard stop vs throttling) | Hosted Proxy / SDK | `UNVERIFIED_NEEDS_SOURCE` | Official `ur.io` docs + live behavior capture | `TBD` |
| **Client Limits** | Maximum concurrent registered/active clients (Free tier) | Operator API / SDK | `UNVERIFIED_NEEDS_SOURCE` | Official `ur.io` docs or live Operator API capture | `TBD` |
| **Client Limits** | Maximum concurrent registered/active clients (Pro / paid tier) | Operator API / SDK | `UNVERIFIED_NEEDS_SOURCE` | Official `ur.io` docs or live Operator API capture | `TBD` |
| **Hosted Proxies** | Maximum concurrent hosted proxies per account (Free tier) | Hosted Proxy | `UNVERIFIED_NEEDS_SOURCE` | Official `ur.io` docs or live Hosted Proxy capture | `TBD` |
| **Hosted Proxies** | Maximum concurrent hosted proxies per account (Pro / paid tier) | Hosted Proxy | `UNVERIFIED_NEEDS_SOURCE` | Official `ur.io` docs or live Hosted Proxy capture | `TBD` |
| **Protocol Matrix** | HTTPS hosted proxy availability (`plan.pro == false && plan.pro_features_enforced == true`) | Hosted Proxy | **Supported** on Free & Pro tiers | Verified from `ur.io` docs & `GET /network/proxies` plan gating | `https://ur.io/docs/hosted-proxies`, `https://ur.io/docs/overview` |
| **Protocol Matrix** | SOCKS5 availability (`plan.pro == false && plan.pro_features_enforced == true`) | Hosted Proxy | **Requires Pro** (`provider.ErrUnsupported` / Exit Code `5` when non-Pro & enforced) | Verified from `ur.io` docs & `GET /network/proxies` plan gating | `https://ur.io/docs/hosted-proxies`, `https://ur.io/docs/overview` |
| **Protocol Matrix** | WireGuard profile generation availability (`plan.pro == false && plan.pro_features_enforced == true`) | Hosted Proxy | **Requires Pro** (`provider.ErrUnsupported` / Exit Code `5` when non-Pro & enforced) | Verified from `ur.io` docs & `GET /network/proxies` plan gating | `https://ur.io/docs/hosted-proxies`, `https://ur.io/docs/overview` |
| **Protocol Matrix** | `unique_exit` hosted proxy feature availability (`plan.pro == false && plan.pro_features_enforced == true`) | Hosted Proxy | **Requires Pro** (`provider.ErrUnsupported` / Exit Code `5` when non-Pro & enforced) | Verified from `ur.io` docs & `GET /network/proxies` plan gating | `https://ur.io/docs/hosted-proxies`, `https://ur.io/docs/overview` |
| **Protocol Matrix** | Native Go SDK routing availability & end-to-end sealing behavior per tier | SDK | `TrackSDK` returns `provider.ErrUnsupported` in v0.1; exact SDK tier limits `UNVERIFIED_NEEDS_SOURCE` | Official `ur.io` SDK docs / repository inspection | `https://ur.io/docs/overview` (SDK limits: `TBD`) |

---

## 2. URnetwork API Surface, Rate Limits & SDK Technical Constraints

| Category | Item / Parameter | Track | Verified Value | Verification Method Needed | Source URL |
| --- | --- | --- | --- | --- | --- |
| **Endpoints** | Base API URL | Operator API / Hosted Proxy | `https://api.bringyour.com` | Verified from `ur.io` API documentation | `https://ur.io/docs/api` |
| **Auth Flow** | Bearer authentication header (`Authorization: Bearer <token>`) | Operator API / Hosted Proxy | Accepts network JWT or long-lived `urn_...` API key | Verified from `ur.io` API documentation | `https://ur.io/docs/api` |
| **Client Read** | `GET /network/clients` | Operator API | Returns `{"clients":[{"client_id","device_id","network_id","description","device_name","device_spec","create_time","auth_time"}]}` | Verified schema + sanitized fixture `clients_list.json` | `https://ur.io/docs/api` |
| **Hosted Proxy Read** | `GET /network/proxies` | Hosted Proxy | Returns `{"clients":[...],"plan":{"pro":bool,"pro_features_enforced":bool}}` | Verified schema + sanitized fixture `proxies_list_free.json` | `https://ur.io/docs/api`, `https://ur.io/docs/hosted-proxies` |
| **API Keys Read** | `GET /account/api-keys` | Operator API | Returns `{"api_keys":[{"id","name","create_time"}]}` | Verified schema + sanitized fixture `api_keys_list.json` | `https://ur.io/docs/api` |
| **Hosted Proxy Create** | `POST /network/auth-client` | Hosted Proxy | Accepts `proxy_config` payload (`description`/`device_name` carry `correlation_tag`) and returns `proxy_config_result` | Verified endpoint semantics; exact optional `proxy_config_result` sub-fields to expand via live capture | `https://ur.io/docs/api` |
| **Client/Proxy Delete** | `POST /network/remove-clients` | Operator API / Hosted Proxy | Removes client(s) by `client_id`; followed by `GET` verification read | Verified endpoint semantics | `https://ur.io/docs/api` |
| **Error Semantics** | HTTP 200 with application `error` object/field | Operator API / Hosted Proxy | `{"error":{"message":"..."}}` on HTTP 200 MUST be treated as failure and reconciled via `GET` (never auto-retried on `POST`) | Verified error behavior + sanitized fixture `error_200.json` | `https://ur.io/docs/api` |
| **Rate Limiting** | Requests/sec, burst limits, and `429` `Retry-After` thresholds | Operator API / Hosted Proxy | `UNVERIFIED_NEEDS_SOURCE` (conservative exponential backoff + `429 Retry-After` implemented for `GET` only) | Official `ur.io` docs or `429` header capture | `TBD` |
| **SDK Build** | Official URnetwork Go SDK module path, license, and `CGO_ENABLED=0` `android/arm64` buildability | SDK | `UNVERIFIED_NEEDS_SOURCE` | Inspect official `ur.io` / URnetwork Go repo `go.mod` & test `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build` | `TBD` |

---

## 3. Pre-M3 Verification Checklist

1. **Keep Numeric Quotas Unfabricated:** Update the remaining `UNVERIFIED_NEEDS_SOURCE` rows above only when exact numbers are observed directly from `ur.io` docs or live authorized captures.
2. **Fixture Hygiene:** All fixtures under [tests/fixtures/urnetwork/](file:///data/data/com.termux/files/home/proxybridge/tests/fixtures/urnetwork/README.md) must adhere strictly to [REDACTION_RULES.md](file:///data/data/com.termux/files/home/proxybridge/tests/fixtures/REDACTION_RULES.md) using dummy UUIDs (`00000000-0000-0000-0000-00000000000...`).
