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
	// AppVersion is the exact application version string. Sent as clientVersion
	// on session init; must match applications.version or the server returns APP_OUTDATED.
	// Sealed client-auth binds the app via the crypto session (no appId/clientVersion in inner body).
	AppVersion string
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
// User-facing text for both success and failure is in Message (not Error).
type ValidateResult struct {
	Success          bool
	Code             string
	Message          string
	Status           *string
	ExpiresAt        *string
	SubscriptionTier int
	Timestamp        int64
}

// RegisterOptions is the sealed register inner body (password required).
// Optional fields are omitted from the sealed JSON when empty.
type RegisterOptions struct {
	Username   string
	Password   string
	Email      string
	LicenseKey string
	HWID       string
}

// LoginOptions is the sealed login inner body.
// HWID is omitted from the sealed JSON when empty.
type LoginOptions struct {
	Username string
	Password string
	HWID     string
}

// UpgradeOptions upgrades a user's linked license (username + license key only; no password).
// HWID is omitted from the sealed JSON when empty.
type UpgradeOptions struct {
	Username   string
	LicenseKey string
	HWID       string
}

// ClientUser is the authenticated user returned by register/login/upgrade.
type ClientUser struct {
	ID            string
	Username      string
	Email         *string
	ApplicationID string
}

// ClientLicense is the linked license on an auth success (may be nil).
type ClientLicense struct {
	ID               string
	Status           string
	ExpiresAt        *string
	SubscriptionTier int
}

// ClientSessionInfo is IP/HWID metadata from an auth success.
type ClientSessionInfo struct {
	IP   string
	HWID *string
}

// ClientAuthResult is a sealed register/login/upgrade response.
// Failures map sealed plaintext message into Error (API field name unchanged).
type ClientAuthResult struct {
	Success      bool
	SessionToken string
	ExpiresAt    string
	User         *ClientUser
	License      *ClientLicense
	Session      *ClientSessionInfo
	// Code and Error are set on failure (server code + sealed plaintext message).
	Code  string
	Error string
}
