# sdkey-go

Official Go client for [SDKey](https://docs.sdkey.dev) license authentication.

Implements the sealed session protocol: Ed25519-verified handshake, HKDF session keys, and AES-256-GCM validate envelopes. See [PROTOCOL.md](./PROTOCOL.md).

## Install

```bash
go get github.com/SDKeyDev/sdkey-go@v0.1.0
```

Requires Go 1.22+.

## Quick start

Embed these values from the SDKey dashboard when you ship your app:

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
		AppPublicKeyB64: "YOUR_APP_PUBLIC_KEY_BASE64",
	})

	result, err := client.Validate(context.Background(), "SDKY-XXXX-XXXX-XXXX-XXXX", "machine-hwid")
	if err != nil {
		if se, ok := err.(*sdkey.Error); ok {
			log.Fatalf("%s %s", se.Code, se.Message)
		}
		log.Fatal(err)
	}
	if result.Success {
		fmt.Println("licensed", result.Status, result.ExpiresAt)
	} else {
		fmt.Println("denied", result.Code, result.Message)
	}
}
```

`Validate` calls `Init` automatically when no session exists. Sessions last ~15 minutes server-side; on `SESSION_EXPIRED` the client clears local state so the next call re-handshakes.

## API

### `sdkey.NewClient(opts)`

| Option | Type | Description |
|---|---|---|
| `APIBaseURL` | `string` | API origin (no trailing slash) |
| `AppID` | `string` | Application UUID |
| `AppPublicKeyB64` | `string` | Raw Ed25519 public key (32 bytes), base64 |
| `HTTPPost` | `HTTPPost` | Optional HTTP POST override (tests / custom transport) |

### Methods

- `Init(ctx)` — challenge handshake; verifies the signed hello; derives the AES session key
- `Validate(ctx, licenseKey, hwid)` — sealed validate; **always** decrypts then verifies the Ed25519 signature before trusting `success`
- `Session()` / `GetSession()` / `ClearSession()` — inspect or drop the local session

### Errors

Protocol / transport failures return `*sdkey.Error` with a `Code`:

`INIT_FAILED` · `HELLO_SIGNATURE_INVALID` · `VALIDATE_RESPONSE_INVALID` · `RESPONSE_SIGNATURE_INVALID` · `SESSION_MISMATCH` · `CLOCK_SKEW` · `NETWORK`

License denials (banned, HWID mismatch, etc.) return a normal `ValidateResult` with `Success=false` — they are not errors.

## Security notes

- Never ship app **private** keys in a client.
- Do not skip signature verification — that is the anti-spoof binding.
- This package is open source; the SDKey server remains a separate product.

## Development

```bash
go test ./...
```

## License

MIT
