package sdkey

import "context"

// HTTPPost posts a JSON body and returns status code plus parsed JSON object.
// Used for injectable transport in tests and custom HTTP stacks.
type HTTPPost func(ctx context.Context, url string, body map[string]any) (status int, response map[string]any, err error)

// ClientOptions configures NewClient.
type ClientOptions struct {
	// APIBaseURL is the API origin (trailing slashes are stripped).
	APIBaseURL string
	// AppID is the application UUID from the SDKey dashboard.
	AppID string
	// AppPublicKeyB64 is the raw Ed25519 public key (32 bytes), standard or URL-safe base64.
	AppPublicKeyB64 string
	// HTTPPost optionally overrides the default HTTPS JSON transport (tests / custom agents).
	HTTPPost HTTPPost
}

// SessionState is the active sealed session after a successful Init.
type SessionState struct {
	SessionID      string
	AESKey         []byte
	ServerNonceB64 string
	HKDFSaltB64    string
}

// ValidateResult is a decrypted, signature-verified license validate response.
// License denials use Success=false with a code; they are not SdkeyError.
type ValidateResult struct {
	Success   bool
	Code      string
	Message   string
	Status    *string
	ExpiresAt *string
	Timestamp int64
}
