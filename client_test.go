package sdkey_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SDKeyDev/sdkey-go"
	"github.com/SDKeyDev/sdkey-go/crypto"
)

func generateEd25519Pair(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, crypto.BytesToBase64(pub)
}

func signPayload(t *testing.T, privateKey ed25519.PrivateKey, payload any) string {
	t.Helper()
	msg, err := crypto.CanonicalJSON(payload)
	if err != nil {
		t.Fatal(err)
	}
	return crypto.BytesToBase64(ed25519.Sign(privateKey, msg))
}

func decodeObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestInitsSessionAndValidatesSealedLicenseResponse(t *testing.T) {
	privateKey, publicKeyB64 := generateEd25519Pair(t)
	appID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	appVersion := "1.0.0"
	sessionID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	serverNonce := make([]byte, 32)
	hkdfSalt := make([]byte, 16)
	if _, err := rand.Read(serverNonce); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(hkdfSalt); err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now().Unix()

	var capturedClientNonce []byte
	var capturedInitBody map[string]any
	var capturedInner map[string]any
	callCount := 0

	httpPost := func(ctx context.Context, url string, body map[string]any) (int, map[string]any, error) {
		callCount++
		switch {
		case strings.HasSuffix(url, "/api/v1/session/init"):
			capturedInitBody = body
			nonceB64, _ := body["clientNonceB64"].(string)
			var err error
			capturedClientNonce, err = crypto.Base64ToBytes(nonceB64)
			if err != nil {
				t.Fatal(err)
			}
			hello := map[string]any{
				"appId":          appID,
				"hkdfSaltB64":    crypto.BytesToBase64(hkdfSalt),
				"serverNonceB64": crypto.BytesToBase64(serverNonce),
				"sessionId":      sessionID,
				"timestamp":      timestamp,
				"v":              crypto.ProtocolVersion,
			}
			return 200, map[string]any{
				"success":        true,
				"appId":          hello["appId"],
				"hkdfSaltB64":    hello["hkdfSaltB64"],
				"serverNonceB64": hello["serverNonceB64"],
				"sessionId":      hello["sessionId"],
				"timestamp":      json.Number(strconv.FormatInt(timestamp, 10)),
				"v":              crypto.ProtocolVersion,
				"signatureB64":   signPayload(t, privateKey, hello),
			}, nil

		case strings.HasSuffix(url, "/api/v1/licenses/validate"):
			if capturedClientNonce == nil {
				t.Fatal("missing client nonce")
			}
			aesKey, err := crypto.DeriveSessionAESKey(
				capturedClientNonce,
				serverNonce,
				crypto.BytesToBase64(hkdfSalt),
				appID,
			)
			if err != nil {
				t.Fatal(err)
			}
			ivB64, _ := body["ivB64"].(string)
			ciphertextB64, _ := body["ciphertextB64"].(string)
			tagB64, _ := body["tagB64"].(string)
			plain, err := crypto.OpenAESGCM(aesKey, map[string]string{
				"ivB64":         ivB64,
				"ciphertextB64": ciphertextB64,
				"tagB64":        tagB64,
			})
			if err != nil {
				t.Fatal(err)
			}
			capturedInner = decodeObject(t, plain)

			toSeal, err := json.Marshal(map[string]any{
				"success":          true,
				"code":             "OK",
				"message":          "validated",
				"status":           "active",
				"expiresAt":        nil,
				"subscriptionTier": 2,
				"sessionId":        sessionID,
				"timestamp":        time.Now().Unix(),
				"v":                crypto.ProtocolVersion,
			})
			if err != nil {
				t.Fatal(err)
			}
			signed := decodeObject(t, toSeal)
			sealed, err := crypto.SealAESGCM(aesKey, toSeal)
			if err != nil {
				t.Fatal(err)
			}
			return 200, map[string]any{
				"sessionId":     sessionID,
				"ivB64":         sealed.IVB64,
				"ciphertextB64": sealed.CiphertextB64,
				"tagB64":        sealed.TagB64,
				"signatureB64":  signPayload(t, privateKey, signed),
			}, nil

		default:
			return 404, map[string]any{"error": "not found"}, nil
		}
	}

	client := sdkey.NewClient(sdkey.ClientOptions{
		APIBaseURL:      "https://api.example.test",
		AppID:           appID,
		AppVersion:      appVersion,
		AppPublicKeyB64: publicKeyB64,
		HTTPPost:        httpPost,
	})

	result, err := client.Validate(context.Background(), "SDKY-TEST-TEST-TEST-TEST", "hwid-1")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.Code != "OK" {
		t.Fatalf("result = %+v", result)
	}
	if result.Message != "validated" {
		t.Fatalf("message = %q", result.Message)
	}
	if result.SubscriptionTier != 2 {
		t.Fatalf("subscriptionTier = %d", result.SubscriptionTier)
	}
	if capturedInitBody["clientVersion"] != appVersion {
		t.Fatalf("clientVersion = %v", capturedInitBody["clientVersion"])
	}
	if capturedInner["hwid"] != "hwid-1" {
		t.Fatalf("inner hwid = %v", capturedInner["hwid"])
	}
	if client.GetSession() == nil || client.GetSession().SessionID != sessionID {
		t.Fatalf("session = %+v", client.GetSession())
	}
	if callCount != 2 {
		t.Fatalf("callCount = %d", callCount)
	}
}

func TestValidateOmitsHwidWhenEmpty(t *testing.T) {
	privateKey, publicKeyB64 := generateEd25519Pair(t)
	appID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	sessionID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	serverNonce := make([]byte, 32)
	hkdfSalt := make([]byte, 16)
	if _, err := rand.Read(serverNonce); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(hkdfSalt); err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now().Unix()
	var capturedClientNonce []byte
	var capturedInner map[string]any

	httpPost := func(ctx context.Context, url string, body map[string]any) (int, map[string]any, error) {
		switch {
		case strings.HasSuffix(url, "/api/v1/session/init"):
			nonceB64, _ := body["clientNonceB64"].(string)
			var err error
			capturedClientNonce, err = crypto.Base64ToBytes(nonceB64)
			if err != nil {
				t.Fatal(err)
			}
			hello := map[string]any{
				"appId":          appID,
				"hkdfSaltB64":    crypto.BytesToBase64(hkdfSalt),
				"serverNonceB64": crypto.BytesToBase64(serverNonce),
				"sessionId":      sessionID,
				"timestamp":      timestamp,
				"v":              crypto.ProtocolVersion,
			}
			return 200, map[string]any{
				"success":        true,
				"hkdfSaltB64":    hello["hkdfSaltB64"],
				"serverNonceB64": hello["serverNonceB64"],
				"sessionId":      hello["sessionId"],
				"timestamp":      json.Number(strconv.FormatInt(timestamp, 10)),
				"v":              crypto.ProtocolVersion,
				"signatureB64":   signPayload(t, privateKey, hello),
			}, nil

		case strings.HasSuffix(url, "/api/v1/licenses/validate"):
			aesKey, err := crypto.DeriveSessionAESKey(
				capturedClientNonce,
				serverNonce,
				crypto.BytesToBase64(hkdfSalt),
				appID,
			)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := crypto.OpenAESGCM(aesKey, map[string]string{
				"ivB64":         body["ivB64"].(string),
				"ciphertextB64": body["ciphertextB64"].(string),
				"tagB64":        body["tagB64"].(string),
			})
			if err != nil {
				t.Fatal(err)
			}
			capturedInner = decodeObject(t, plain)
			toSeal, err := json.Marshal(map[string]any{
				"success":          true,
				"code":             "OK",
				"message":          "validated",
				"status":           "active",
				"expiresAt":        nil,
				"subscriptionTier": 0,
				"sessionId":        sessionID,
				"timestamp":        time.Now().Unix(),
				"v":                crypto.ProtocolVersion,
			})
			if err != nil {
				t.Fatal(err)
			}
			signed := decodeObject(t, toSeal)
			sealed, err := crypto.SealAESGCM(aesKey, toSeal)
			if err != nil {
				t.Fatal(err)
			}
			return 200, map[string]any{
				"sessionId":     sessionID,
				"ivB64":         sealed.IVB64,
				"ciphertextB64": sealed.CiphertextB64,
				"tagB64":        sealed.TagB64,
				"signatureB64":  signPayload(t, privateKey, signed),
			}, nil
		default:
			return 404, map[string]any{"error": "not found"}, nil
		}
	}

	client := sdkey.NewClient(sdkey.ClientOptions{
		APIBaseURL:      "https://api.example.test",
		AppID:           appID,
		AppVersion:      "1.0.0",
		AppPublicKeyB64: publicKeyB64,
		HTTPPost:        httpPost,
	})

	if _, err := client.Validate(context.Background(), "SDKY-TEST", ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := capturedInner["hwid"]; ok {
		t.Fatalf("expected hwid omitted, got %v", capturedInner["hwid"])
	}
}

func TestInitSurfacesServerErrorAndCode(t *testing.T) {
	_, publicKeyB64 := generateEd25519Pair(t)

	httpPost := func(ctx context.Context, url string, body map[string]any) (int, map[string]any, error) {
		return 403, map[string]any{
			"success": false,
			"error":   "Client version outdated",
			"code":    "APP_OUTDATED",
		}, nil
	}

	client := sdkey.NewClient(sdkey.ClientOptions{
		APIBaseURL:      "https://api.example.test",
		AppID:           "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		AppVersion:      "0.0.1",
		AppPublicKeyB64: publicKeyB64,
		HTTPPost:        httpPost,
	})

	_, err := client.Init(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	var se *sdkey.Error
	if !errors.As(err, &se) || se.Code != sdkey.ErrInitFailed {
		t.Fatalf("got %v", err)
	}
	if se.Message != "Client version outdated" {
		t.Fatalf("message = %q", se.Message)
	}
	if se.ServerCode != "APP_OUTDATED" {
		t.Fatalf("serverCode = %q", se.ServerCode)
	}
}

func TestThrowsSdkeyErrorWhenHelloSignatureIsWrong(t *testing.T) {
	_, publicKeyB64 := generateEd25519Pair(t)
	otherPriv, _ := generateEd25519Pair(t)

	httpPost := func(ctx context.Context, url string, body map[string]any) (int, map[string]any, error) {
		ts := time.Now().Unix()
		hello := map[string]any{
			"appId":          "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
			"hkdfSaltB64":    crypto.BytesToBase64(make([]byte, 16)),
			"serverNonceB64": crypto.BytesToBase64(make([]byte, 32)),
			"sessionId":      "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
			"timestamp":      ts,
			"v":              crypto.ProtocolVersion,
		}
		return 200, map[string]any{
			"success":        true,
			"hkdfSaltB64":    hello["hkdfSaltB64"],
			"serverNonceB64": hello["serverNonceB64"],
			"sessionId":      hello["sessionId"],
			"timestamp":      json.Number(strconv.FormatInt(ts, 10)),
			"v":              crypto.ProtocolVersion,
			"signatureB64":   signPayload(t, otherPriv, hello),
		}, nil
	}

	client := sdkey.NewClient(sdkey.ClientOptions{
		APIBaseURL:      "https://api.example.test",
		AppID:           "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		AppVersion:      "1.0.0",
		AppPublicKeyB64: publicKeyB64,
		HTTPPost:        httpPost,
	})

	_, err := client.Init(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	var se *sdkey.Error
	if !errors.As(err, &se) || se.Code != sdkey.ErrHelloSignatureInvalid {
		t.Fatalf("got %v", err)
	}
}
