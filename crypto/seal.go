package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// SealedEnvelope is the AES-GCM wire form with a separate authentication tag.
type SealedEnvelope struct {
	IVB64         string
	CiphertextB64 string
	TagB64        string
}

// AsWire returns camelCase fields for JSON request/response envelopes.
func (e SealedEnvelope) AsWire() map[string]string {
	return map[string]string{
		"ivB64":         e.IVB64,
		"ciphertextB64": e.CiphertextB64,
		"tagB64":        e.TagB64,
	}
}

// ImportPublicKey decodes a raw 32-byte Ed25519 public key from base64.
func ImportPublicKey(publicKeyB64 string) (ed25519.PublicKey, error) {
	raw, err := Base64ToBytes(publicKeyB64)
	if err != nil {
		return nil, fmt.Errorf("import public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("import public key: want %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// VerifySignature verifies Ed25519 over canonical JSON of payload.
func VerifySignature(publicKey ed25519.PublicKey, payload any, signatureB64 string) (bool, error) {
	sig, err := Base64ToBytes(signatureB64)
	if err != nil {
		return false, nil
	}
	msg, err := CanonicalJSON(payload)
	if err != nil {
		return false, err
	}
	return ed25519.Verify(publicKey, msg, sig), nil
}

// DeriveSessionAESKey derives the 32-byte AES key via HKDF-SHA256.
//
//	IKM  = clientNonce || serverNonce
//	info = UTF8("sdkey-session-v1" || appId)
func DeriveSessionAESKey(clientNonce, serverNonce []byte, saltB64, appID string) ([]byte, error) {
	salt, err := Base64ToBytes(saltB64)
	if err != nil {
		return nil, fmt.Errorf("derive session key: salt: %w", err)
	}
	ikm := make([]byte, 0, len(clientNonce)+len(serverNonce))
	ikm = append(ikm, clientNonce...)
	ikm = append(ikm, serverNonce...)
	info := []byte(SessionHKDFInfoPrefix + appID)

	r := hkdf.New(sha256.New, ikm, salt, info)
	key := make([]byte, SessionAESKeyBytes)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, fmt.Errorf("derive session key: %w", err)
	}
	return key, nil
}

// SealAESGCM encrypts plaintext and returns IV / ciphertext / tag as separate base64 fields.
func SealAESGCM(aesKey, plaintext []byte) (SealedEnvelope, error) {
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return SealedEnvelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SealedEnvelope{}, err
	}
	if gcm.NonceSize() != AESGCMIVBytes {
		return SealedEnvelope{}, fmt.Errorf("unexpected GCM nonce size %d", gcm.NonceSize())
	}

	iv := make([]byte, AESGCMIVBytes)
	if _, err := rand.Read(iv); err != nil {
		return SealedEnvelope{}, err
	}

	encrypted := gcm.Seal(nil, iv, plaintext, nil)
	if len(encrypted) < AESGCMTagBytes {
		return SealedEnvelope{}, fmt.Errorf("seal: ciphertext too short")
	}
	ciphertext := encrypted[:len(encrypted)-AESGCMTagBytes]
	tag := encrypted[len(encrypted)-AESGCMTagBytes:]

	return SealedEnvelope{
		IVB64:         BytesToBase64(iv),
		CiphertextB64: BytesToBase64(ciphertext),
		TagB64:        BytesToBase64(tag),
	}, nil
}

// OpenAESGCM decrypts a sealed envelope (struct or wire map with ivB64/ciphertextB64/tagB64).
func OpenAESGCM(aesKey []byte, envelope any) ([]byte, error) {
	ivB64, ciphertextB64, tagB64, err := envelopeFields(envelope)
	if err != nil {
		return nil, err
	}

	iv, err := Base64ToBytes(ivB64)
	if err != nil {
		return nil, err
	}
	ciphertext, err := Base64ToBytes(ciphertextB64)
	if err != nil {
		return nil, err
	}
	tag, err := Base64ToBytes(tagB64)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	combined := append(append([]byte{}, ciphertext...), tag...)
	return gcm.Open(nil, iv, combined, nil)
}

func envelopeFields(envelope any) (ivB64, ciphertextB64, tagB64 string, err error) {
	switch e := envelope.(type) {
	case SealedEnvelope:
		return e.IVB64, e.CiphertextB64, e.TagB64, nil
	case *SealedEnvelope:
		return e.IVB64, e.CiphertextB64, e.TagB64, nil
	case map[string]string:
		return pickField(e, "ivB64", "iv_b64"),
			pickField(e, "ciphertextB64", "ciphertext_b64"),
			pickField(e, "tagB64", "tag_b64"), nil
	case map[string]any:
		return anyString(e, "ivB64", "iv_b64"),
			anyString(e, "ciphertextB64", "ciphertext_b64"),
			anyString(e, "tagB64", "tag_b64"), nil
	default:
		return "", "", "", fmt.Errorf("open aes gcm: unsupported envelope type %T", envelope)
	}
}

func pickField(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return ""
}

func anyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}
