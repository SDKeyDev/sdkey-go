package sdkey

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// GetHardwareID returns a SHA-256 hex digest of a stable OS machine identifier.
//
// It reads a platform-specific machine ID (Windows MachineGuid, Linux machine-id,
// or macOS IOPlatformUUID), trims whitespace, hashes the UTF-8 bytes with SHA-256,
// and returns lowercase hex (64 characters).
//
// Opt-in only — pass the result to Validate / Register / Login / Upgrade when
// binding a license to a machine. Omit (empty string) for web clients.
//
// Returns *Error with Code HWID_UNAVAILABLE if the platform is unsupported or
// the machine ID is missing/empty. Does not invent a random ID.
func GetHardwareID() (string, error) {
	raw, err := readRawMachineID()
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", newError(ErrHWIDUnavailable, "Machine identifier is empty", nil)
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:]), nil
}

// readRawMachineID is the platform reader; tests may override it.
var readRawMachineID = platformReadRawMachineID
