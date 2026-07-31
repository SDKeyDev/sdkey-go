# SDKey Client Protocol (C++ / C# / TypeScript implementer guide)

This document describes the SDKey client wire protocol. Native clients must implement the same byte layouts and verification order. An in-repo TypeScript helper (`SdkeyClient` in `@sdkey/sdk`) implements this protocol for session init, sealed validate, and sealed client auth (register / login / upgrade).

## Embed at build time

| Constant | Description |
|---|---|
| `API_BASE_URL` | e.g. `https://api.sdkey.dev` (no trailing slash) |
| `APP_ID` | Application UUID |
| `APP_VERSION` | Exact app version string (must match `applications.version`) |
| `APP_PUBLIC_KEY` | Ed25519 public key, 32 raw bytes (or base64 of those bytes) |

## Algorithms

| Primitive | Spec |
|---|---|
| App identity | Ed25519 sign / verify |
| Session key | HKDF-SHA256 → 32-byte AES key |
| Payload seal | AES-256-GCM, 12-byte IV, 128-bit tag |
| Canonical JSON | Object keys sorted lexicographically, no insignificant whitespace |
| Clock skew | Reject if `\|now - timestamp\| > 60` seconds |

## Session key derivation

```
IKM  = clientNonce (32) || serverNonce (32)
salt = SESSION_HKDF_SALT (from signed hello as hkdfSaltB64)
info = UTF8("sdkey-session-v1" || appId)
OKM  = HKDF-SHA256(IKM, salt, info, length=32)
```

## Flow

### 1. `POST /api/v1/session/init`

Request:

```json
{
  "appId": "<uuid>",
  "clientNonceB64": "<base64 32 bytes>",
  "clientVersion": "<exact app version>"
}
```

`clientVersion` must exactly match the application's configured version. Mismatch → `APP_OUTDATED`. Banned client IP → `IP_BANNED`. Disabled app → `APP_DISABLED`.

Success response (no `message` field):

```json
{
  "success": true,
  "sessionId": "<uuid>",
  "serverNonceB64": "...",
  "hkdfSaltB64": "...",
  "timestamp": 1720000000,
  "signatureB64": "...",
  "v": 1
}
```

Failures are plaintext JSON. Customizable text for `APP_DISABLED` / `APP_OUTDATED` / `IP_BANNED` is in `error` (from app `responseMessages`):

```json
{
  "success": false,
  "error": "Client version outdated",
  "code": "APP_OUTDATED"
}
```

**Client must** verify Ed25519 signature over canonical JSON of:

```json
{
  "appId": "...",
  "hkdfSaltB64": "...",
  "serverNonceB64": "...",
  "sessionId": "...",
  "timestamp": 1720000000,
  "v": 1
}
```

Then derive the AES session key.

### 2. `POST /api/v1/licenses/validate`

Outer request envelope (HTTPS JSON):

```json
{
  "sessionId": "...",
  "ivB64": "...",
  "ciphertextB64": "...",
  "tagB64": "..."
}
```

Inner plaintext (before AES-GCM seal):

```json
{
  "hwid": "...",
  "licenseKey": "SDKY-....",
  "nonce": "<base64 16 bytes>",
  "timestamp": 1720000001,
  "v": 1
}
```

`hwid` is **optional**. When omitted, the server skips HWID lock, HWID mismatch, and HWID-ban checks. When present and the app has `hwidLockEnabled` (default true), first-use binding and mismatch rules apply. IP bans apply regardless of HWID. Message strings for many codes are editable per app (`responseMessages` on `PATCH /api/v1/apps/:id/settings`).

Response envelope:

```json
{
  "sessionId": "...",
  "ivB64": "...",
  "ciphertextB64": "...",
  "tagB64": "...",
  "signatureB64": "..."
}
```

After AES-GCM open, **both success and failure plaintext include `message`** (not a top-level `error`). Success uses the app's `OK` response message. Success also includes integer `subscriptionTier` (≥ 0; default `0` when the license was created without a tier):

```json
{
  "success": true,
  "code": "OK",
  "message": "validated",
  "status": "active",
  "expiresAt": "2026-01-01T00:00:00.000Z",
  "subscriptionTier": 0,
  "sessionId": "...",
  "timestamp": 1720000001,
  "v": 1
}
```

Sealed failure plaintext example:

```json
{
  "success": false,
  "code": "HWID_MISMATCH",
  "message": "Hardware ID mismatch",
  "status": null,
  "expiresAt": null,
  "sessionId": "...",
  "timestamp": 1720000001,
  "v": 1
}
```

Plaintext validate (integration / when `CRYPTO_ENFORCE` is off): success has top-level `message`; failures use `{ success: false, error, code }`.

**Client order of operations (mandatory):**

1. AES-GCM open → plaintext JSON  
2. Ed25519 verify(`APP_PUBLIC_KEY`, `canonicalJson(plaintext)`, `signature`)  
3. Check `timestamp` skew and `sessionId` match  
4. Only then honor `success`

Skipping step 2 defeats anti-spoof protection. A patched binary that skips verify can still be attacked offline — document this honestly to customers.

## Sealed client auth (register / login / upgrade)

Client register, login, and upgrade use the **same sealed-session wire model as validate**: `POST /session/init` first, then outer `sealedEnvelopeSchema`, inner nonce / timestamp / `v`, replay + clock-skew checks, and **sign then seal** responses. Application binding (`applicationId`) and version gating come from the crypto session — do **not** put `appId` or `clientVersion` in the inner body.

**`CRYPTO_ENFORCE`:** sealed envelopes are always accepted. Plaintext JSON client-auth bodies (with `appId` + `clientVersion`) are only accepted when `CRYPTO_ENFORCE=false` (local / integration). Production with `CRYPTO_ENFORCE=true` rejects plaintext on these paths with `400 CRYPTO_REQUIRED`.

Optional `hwid` follows the same skip-when-omitted rules as validate. Rate limit: 30 / min / IP (`clientAuth`). Opaque `sessionToken` TTL: 7 days (`USER_SESSION_TTL_SECONDS`).

Outer request envelope (HTTPS JSON) — identical to validate:

```json
{
  "sessionId": "...",
  "ivB64": "...",
  "ciphertextB64": "...",
  "tagB64": "..."
}
```

Response envelope (adds `signatureB64`) — identical to validate:

```json
{
  "sessionId": "...",
  "ivB64": "...",
  "ciphertextB64": "...",
  "tagB64": "...",
  "signatureB64": "..."
}
```

**Client order of operations (mandatory)** — same as validate:

1. AES-GCM open → plaintext JSON  
2. Ed25519 verify(`APP_PUBLIC_KEY`, `canonicalJson(plaintext)`, `signature`)  
3. Check `timestamp` skew (±60s) and `sessionId` match  
4. Only then honor `success` / `sessionToken`

Sealed business failures (and crypto protocol failures after a valid session) typically return HTTP **200** with a sealed body so clients always take the decrypt/verify path.

### `POST /api/v1/client/register`

Inner plaintext (before AES-GCM seal):

```json
{
  "username": "player1",
  "password": "••••••••",
  "email": "optional@example.com",
  "licenseKey": "SDKY-....",
  "hwid": "...",
  "nonce": "<base64 16 bytes>",
  "timestamp": 1720000001,
  "v": 1
}
```

Username: 3–64 chars, `[a-zA-Z0-9._-]`. Password: 8–128. `email`, `licenseKey`, and `hwid` are optional on the wire. `licenseKey` may be required by app setting `requireLicenseToRegister` (default true) → `LICENSE_REQUIRED` when missing. Success returns an opaque user session inside the sealed plaintext (see below).

### `POST /api/v1/client/login`

Inner plaintext:

```json
{
  "username": "player1",
  "password": "••••••••",
  "hwid": "...",
  "nonce": "<base64 16 bytes>",
  "timestamp": 1720000001,
  "v": 1
}
```

### `POST /api/v1/client/upgrade`

Upgrade the user's linked license with a higher-tier key. **No password** — username + new key only. New key's `subscriptionTier` must be **greater than** the user's current tier (no linked license → current = `0`).

Inner plaintext:

```json
{
  "username": "player1",
  "licenseKey": "SDKY-....",
  "hwid": "...",
  "nonce": "<base64 16 bytes>",
  "timestamp": 1720000001,
  "v": 1
}
```

### Sealed auth response plaintext

After AES-GCM open, **both success and failure plaintext include `message`** (not a top-level `error`). Signed fields:

| Field | Notes |
|---|---|
| `success` | boolean |
| `code` | stable machine code |
| `message` | human-readable (editable per app for many codes) |
| `sessionId` | must match request session |
| `timestamp` | unix seconds |
| `v` | protocol version (`1`) |
| `sessionToken`, `expiresAt`, `user`, `license`, `session` | present on success |

Success example:

```json
{
  "success": true,
  "code": "OK",
  "message": "ok",
  "sessionId": "...",
  "timestamp": 1720000001,
  "v": 1,
  "sessionToken": "<opaque>",
  "expiresAt": "2026-01-01T00:00:00.000Z",
  "user": {
    "id": "<uuid>",
    "username": "player1",
    "email": null,
    "applicationId": "<uuid>"
  },
  "license": {
    "id": "<uuid>",
    "status": "active",
    "expiresAt": null,
    "subscriptionTier": 1
  },
  "session": {
    "ip": "203.0.113.1",
    "hwid": "..."
  }
}
```

Sealed failure plaintext example:

```json
{
  "success": false,
  "code": "INVALID_CREDENTIALS",
  "message": "Invalid username or password",
  "sessionId": "...",
  "timestamp": 1720000001,
  "v": 1
}
```

`license` may be `null` when the user has no linked license. Never send or echo passwords in responses.

Plaintext client-auth bodies (when `CRYPTO_ENFORCE=false` only) still use top-level `error` on failure and omit the sealed `message` / `sessionId` / `timestamp` / `v` envelope fields — local integration only.

## Sealed operations checklist

Every path below accepts a sealed envelope (and **requires** it when `CRYPTO_ENFORCE=true`). Paths are relative to `/api/v1/`.

| Operation | Method + path | Inner body (sealed) | Notes |
|---|---|---|---|
| Validate | `POST /licenses/validate` | `licenseKey`, optional `hwid`, `nonce`, `timestamp`, `v` | Sign-then-seal response; verify order above |
| Register | `POST /client/register` | `username`, `password`, optional `email` / `licenseKey` / `hwid`, `nonce`, `timestamp`, `v` | `appId` / `clientVersion` from session |
| Login | `POST /client/login` | `username`, `password`, optional `hwid`, `nonce`, `timestamp`, `v` | Same outer envelope + verify order |
| Upgrade | `POST /client/upgrade` | `username`, `licenseKey`, optional `hwid`, `nonce`, `timestamp`, `v` | No password; tier must increase |

Registry source of truth in-repo: `SEALED_CLIENT_OPERATIONS` in `@sdkey/shared`.

## Failure codes

### Sealed validate / crypto session

`SESSION_EXPIRED`, `CLOCK_SKEW`, `REPLAY`, `LICENSE_NOT_FOUND`, `APP_MISMATCH`, `BANNED`, `EXPIRED`, `HWID_MISMATCH`, `DECRYPT_FAIL`, `APP_DISABLED`, `APP_OUTDATED`, `HWID_BANNED`, `IP_BANNED`

Cryptographic protocol failures after a valid session typically return HTTP **200** with a sealed body so clients always take the decrypt/verify path. Session init failures (version / IP / disabled) return plaintext JSON errors.

### Sealed client auth

Also: `LICENSE_REQUIRED`, `INVALID_CREDENTIALS`, `USERNAME_TAKEN`, `USER_NOT_FOUND`, `TIER_NOT_HIGHER`, plus shared codes such as `APP_OUTDATED`, `APP_DISABLED`, `IP_BANNED`, `HWID_BANNED`, `LICENSE_NOT_FOUND`, `BANNED`, `EXPIRED`, `APP_MISMATCH`, `SESSION_EXPIRED`, `CLOCK_SKEW`, `REPLAY`, `DECRYPT_FAIL`. (`REGISTER_DISABLED` is a reserved editable message key.)

Sealed failure plaintext — customizable text is in **`message`** (not top-level `error`):

```json
{
  "success": false,
  "code": "TIER_NOT_HIGHER",
  "message": "License tier must be higher than the current tier",
  "sessionId": "...",
  "timestamp": 1720000001,
  "v": 1
}
```

Plaintext client-auth failures (`CRYPTO_ENFORCE=false` only) still use `{ "success": false, "error": "...", "code": "..." }`.

## Threat model notes

- TLS alone is insufficient: an attacker who injects at the process boundary after decrypt can feed `success: true` unless Ed25519 verify binds the response to the app public key.
- Debugger skip-verify remains a residual bypass class for determined attackers.

## Account modes vs validate wire format

**Dashboard Private mode does not change this validate protocol.** Sealed validate still sends plaintext `licenseKey` inside the AES-GCM inner payload. Private mode only changes how developers mint and store inventory (client-side mint → server stores hash/prefix only).

Future hash-only validate (anti-replay + app binding without presenting plaintext) is explicitly out of scope for this release.

## Developer tooling (not part of sealed protocol)

Cookie or `Authorization: Bearer sdk_live_…` covers dashboard-equivalent management: `PATCH /api/v1/apps/:id/settings`, `DELETE /api/v1/apps/:id` (cascades licenses, users, bans, logs), ban list/delete, `POST /api/v1/licenses/:id/ban` with scopes, create licenses with `subscriptionTier`, `POST /api/v1/licenses/:id/tier`, `POST /api/v1/licenses/:id/reset-hwid`, `POST /api/v1/apps/:id/users` (create end-user; optional `licenseKey`, respects `requireLicenseToRegister`), `POST /api/v1/apps/:id/users/:userId/reset-hwid`, and `GET /api/v1/apps/:id/users`. See the web docs (API keys + API reference).
