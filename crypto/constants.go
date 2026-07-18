// Package crypto implements SDKey sealed-session wire helpers.
package crypto

// Wire-protocol constants (protocol v1).
const (
	ProtocolVersion = 1

	ClockSkewSeconds = 60

	ClientNonceBytes   = 32
	ServerNonceBytes   = 32
	ValidateNonceBytes = 16

	AESGCMIVBytes      = 12
	AESGCMTagBits      = 128
	AESGCMTagBytes     = 16
	SessionAESKeyBytes = 32

	SessionHKDFInfoPrefix = "sdkey-session-v1"
)

// ValidateFailureCodes are sealed validate response codes (success: false).
// These are returned as ValidateResult denials, not SdkeyError.
var ValidateFailureCodes = []string{
	"SESSION_EXPIRED",
	"CLOCK_SKEW",
	"REPLAY",
	"LICENSE_NOT_FOUND",
	"APP_MISMATCH",
	"BANNED",
	"EXPIRED",
	"HWID_MISMATCH",
	"DECRYPT_FAIL",
	"APP_DISABLED",
}
