# sdkey-go

Official Go client for [SDKey](https://docs.sdkey.dev) license authentication.

Implements the sealed session protocol: Ed25519-verified handshake, HKDF session keys, and AES-256-GCM envelopes for validate **and** register/login/upgrade. See [PROTOCOL.md](./PROTOCOL.md).

## Install

```bash
go get github.com/SDKeyDev/sdkey-go@v0.4.0
```

Requires Go 1.22+.

## Quick start

Embed these values from the SDKey dashboard when you ship your app. **`AppVersion` must exactly match** the application's configured version or session init returns `APP_OUTDATED`.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/SDKeyDev/sdkey-go"
)

func main() {
	client := sdkey.NewClient(sdkey.ClientOptions{
		APIBaseURL:      "https://api.sdkey.dev",
		AppID:           "YOUR_APP_ID",
		AppVersion:      "1.0.0",
		AppPublicKeyB64: "YOUR_APP_PUBLIC_KEY_BASE64",
	})

	hwid, err := sdkey.GetHardwareID() // desktop; use "" on web
	if err != nil {
		log.Fatal(err)
	}
	result, err := client.Validate(context.Background(), "SDKY-XXXX-XXXX-XXXX-XXXX", hwid)
	if err != nil {
		if se, ok := err.(*sdkey.Error); ok {
			log.Fatalf("%s %s (server=%s)", se.Code, se.Message, se.ServerCode)
		}
		log.Fatal(err)
	}
	if result.Success {
		fmt.Println("licensed", result.Status, result.SubscriptionTier, result.Message)
	} else {
		fmt.Println("denied", result.Code, result.Message)
	}
}
```

`Validate` / `Register` / `Login` / `Upgrade` call `Init` automatically when no session exists. Sessions last ~15 minutes server-side; on `SESSION_EXPIRED` the client clears local state so the next call re-handshakes.

### Hardware ID

`GetHardwareID()` reads a stable OS machine identifier (Windows `MachineGuid`, Linux `/etc/machine-id`, macOS `IOPlatformUUID`), SHA-256-hashes the trimmed UTF-8 bytes, and returns lowercase hex. It is **opt-in** — pass the result into `Validate` / `Register` / `Login` / `Upgrade` for desktop binding; pass `""` on web so the server skips HWID lock, mismatch, and HWID-ban checks (IP bans still apply). On unsupported platforms or missing IDs it returns `*Error` with code `HWID_UNAVAILABLE` (never invents a random ID).

## Client auth (register / login / upgrade)

These calls use the **same sealed wire model as validate**: outer `{ sessionId, ivB64, ciphertextB64, tagB64 }`. Application binding comes from the crypto session — do **not** put `appId` / `clientVersion` in the inner body. With `CRYPTO_ENFORCE=true`, plaintext client-auth bodies are rejected (`CRYPTO_REQUIRED`).

```go
reg, err := client.Register(context.Background(), sdkey.RegisterOptions{
	Username:   "player1",
	Password:   "password123",
	LicenseKey: "SDKY-XXXX-XXXX-XXXX-XXXX", // may be required by app settings
	HWID:       "", // optional; sdkey.GetHardwareID() on desktop
})
if err != nil {
	log.Fatal(err)
}
if !reg.Success {
	log.Fatalf("%s: %s", reg.Code, reg.Error) // Error maps sealed plaintext message
}
fmt.Println("session", reg.SessionToken, reg.ExpiresAt)

login, err := client.Login(context.Background(), sdkey.LoginOptions{
	Username: "player1",
	Password: "password123",
})
_ = login

// Upgrade: username + license key only (no password). New tier must be strictly higher.
up, err := client.Upgrade(context.Background(), sdkey.UpgradeOptions{
	Username:   "player1",
	LicenseKey: "SDKY-YYYY-YYYY-YYYY-YYYY",
})
_ = up
```

The opaque `sessionToken` from auth is **not** the crypto `sessionId` used for sealed envelopes.

## Where `message` vs `error` appears

Per-app `responseMessages` may customize these strings. The SDK returns them as-is.

| Surface | Success text field | Failure text field |
|---|---|---|
| Session init | *(none)* | `error` (on `*sdkey.Error.Message`, plus `ServerCode`) |
| Sealed validate | `message` | `message` |
| Sealed register/login/upgrade | `message` (wire) | `message` → `ClientAuthResult.Error` |

### Sealed validate success

```json
{
  "success": true,
  "code": "OK",
  "message": "validated",
  "status": "active",
  "expiresAt": null,
  "subscriptionTier": 0,
  "sessionId": "...",
  "timestamp": 1720000001,
  "v": 1
}
```

### Sealed validate failure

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

### Sealed client-auth failure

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

### Session init failure

```json
{
  "success": false,
  "error": "Client version outdated",
  "code": "APP_OUTDATED"
}
```

## API

### `sdkey.NewClient(opts)`

| Option | Type | Description |
|---|---|---|
| `APIBaseURL` | `string` | API origin (no trailing slash) |
| `AppID` | `string` | Application UUID |
| `AppVersion` | `string` | Exact app version → sent as `clientVersion` on session init |
| `AppPublicKeyB64` | `string` | Raw Ed25519 public key (32 bytes), base64 |
| `HTTPPost` | `HTTPPost` | Optional HTTP POST override (tests / custom transport) |

### Methods

- `Init(ctx)` — challenge handshake; verifies the signed hello; derives the AES session key
- `Validate(ctx, licenseKey, hwid)` — sealed validate; empty `hwid` omits the field; **always** decrypts then verifies Ed25519 before trusting `success`
- `Register(ctx, opts)` / `Login(ctx, opts)` / `Upgrade(ctx, opts)` — sealed `/api/v1/client/*` (same envelope + verify order as validate)
- `GetHardwareID()` — SHA-256 hex of a stable OS machine ID (desktop opt-in)
- `Session()` / `GetSession()` / `ClearSession()` — inspect or drop the local crypto session

### Errors

Protocol / transport failures return `*sdkey.Error` with a `Code` and optional `ServerCode`:

`INIT_FAILED` · `HELLO_SIGNATURE_INVALID` · `VALIDATE_RESPONSE_INVALID` · `RESPONSE_SIGNATURE_INVALID` · `SESSION_MISMATCH` · `CLOCK_SKEW` · `AUTH_FAILED` · `NETWORK` · `HWID_UNAVAILABLE`

License denials return a normal `ValidateResult` with `Success=false`. Auth business failures return `ClientAuthResult` with `Success=false` and server `Code` / `Error` (from sealed `message`).

This package does **not** implement developer tooling / Bearer (`sdk_live_…`) management APIs.

## Security notes

- Never ship app **private** keys in a client.
- Do not skip signature verification — that is the anti-spoof binding.
- This package is open source; the SDKey server remains a separate product.

## Breaking change (v0.4.0)

Plaintext register/login/upgrade bodies are no longer sent. Production APIs with `CRYPTO_ENFORCE=true` reject plaintext client-auth with `CRYPTO_REQUIRED`.

## Development

```bash
go test ./...
```

## License

MIT
