package crypto

import (
	"encoding/base64"
	"strings"
)

// BytesToBase64 encodes data as standard base64 (no padding quirks).
func BytesToBase64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// Base64ToBytes decodes standard or URL-safe base64, with optional padding.
func Base64ToBytes(b64 string) ([]byte, error) {
	normalized := strings.ReplaceAll(b64, "-", "+")
	normalized = strings.ReplaceAll(normalized, "_", "/")
	if pad := len(normalized) % 4; pad != 0 {
		normalized += strings.Repeat("=", 4-pad)
	}
	return base64.StdEncoding.DecodeString(normalized)
}
