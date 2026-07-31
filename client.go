package sdkey

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/SDKeyDev/sdkey-go/crypto"
)

// Client is the SDKey license client.
//
// Flow: Init (session handshake) → sealed Validate / Register / Login / Upgrade.
// Sealed operations call Init automatically when no session exists.
type Client struct {
	apiBaseURL      string
	appID           string
	appVersion      string
	appPublicKeyB64 string
	httpPost        HTTPPost

	publicKey ed25519.PublicKey
	session   *SessionState
}

// NewClient constructs a Client from options.
func NewClient(opts ClientOptions) *Client {
	post := opts.HTTPPost
	if post == nil {
		post = defaultHTTPPost
	}
	return &Client{
		apiBaseURL:      strings.TrimRight(opts.APIBaseURL, "/"),
		appID:           opts.AppID,
		appVersion:      opts.AppVersion,
		appPublicKeyB64: opts.AppPublicKeyB64,
		httpPost:        post,
	}
}

// Session returns the active session, if any.
func (c *Client) Session() *SessionState {
	return c.session
}

// GetSession is an alias for Session (API parity with Python get_session).
func (c *Client) GetSession() *SessionState {
	return c.Session()
}

// ClearSession drops the current session (next sealed call will re-init).
func (c *Client) ClearSession() {
	c.session = nil
}

// Init performs the challenge handshake, verifies the signed hello, and derives the AES session key.
// Sends clientVersion from AppVersion. Failures surface the server error string and code.
func (c *Client) Init(ctx context.Context) (*SessionState, error) {
	if c.appVersion == "" {
		return nil, newError(ErrInitFailed, "AppVersion is required", nil)
	}

	pub, err := crypto.ImportPublicKey(c.appPublicKeyB64)
	if err != nil {
		return nil, newError(ErrUnknown, "invalid app public key", err)
	}
	c.publicKey = pub

	clientNonce := make([]byte, crypto.ClientNonceBytes)
	if _, err := rand.Read(clientNonce); err != nil {
		return nil, newError(ErrUnknown, "generate client nonce failed", err)
	}

	status, body, err := c.httpPost(ctx, c.apiBaseURL+"/api/v1/session/init", map[string]any{
		"appId":          c.appID,
		"clientNonceB64": crypto.BytesToBase64(clientNonce),
		"clientVersion":  c.appVersion,
	})
	if err != nil {
		return nil, newError(ErrNetwork, "session init request failed", err)
	}

	success, _ := body["success"].(bool)
	if status < 200 || status >= 300 || !success {
		msg := "session init failed"
		if e, ok := body["error"].(string); ok && e != "" {
			msg = e
		}
		serverCode, _ := body["code"].(string)
		return nil, newErrorWithServerCode(ErrInitFailed, msg, serverCode, nil)
	}

	hkdfSaltB64, _ := body["hkdfSaltB64"].(string)
	serverNonceB64, _ := body["serverNonceB64"].(string)
	sessionID, _ := body["sessionId"].(string)
	signatureB64, _ := body["signatureB64"].(string)

	hello := map[string]any{
		"appId":          c.appID,
		"hkdfSaltB64":    hkdfSaltB64,
		"serverNonceB64": serverNonceB64,
		"sessionId":      sessionID,
		"timestamp":      body["timestamp"],
		"v":              crypto.ProtocolVersion,
	}

	ok, err := crypto.VerifySignature(c.publicKey, hello, signatureB64)
	if err != nil {
		return nil, newError(ErrHelloSignatureInvalid, "hello signature verification failed", err)
	}
	if !ok {
		return nil, newError(ErrHelloSignatureInvalid, "hello signature verification failed", nil)
	}

	serverNonce, err := crypto.Base64ToBytes(serverNonceB64)
	if err != nil {
		return nil, newError(ErrInitFailed, "invalid serverNonceB64", err)
	}
	aesKey, err := crypto.DeriveSessionAESKey(clientNonce, serverNonce, hkdfSaltB64, c.appID)
	if err != nil {
		return nil, newError(ErrInitFailed, "session key derivation failed", err)
	}

	c.session = &SessionState{
		SessionID:      sessionID,
		AESKey:         aesKey,
		ServerNonceB64: serverNonceB64,
		HKDFSaltB64:    hkdfSaltB64,
	}
	return c.session, nil
}

// sealedRpc seals inner, POSTs to /api/v1/{path}, then open → verify → sessionId + skew.
// Caller honors success after crypto checks complete.
func (c *Client) sealedRpc(ctx context.Context, path string, inner map[string]any) (map[string]any, error) {
	if c.session == nil || c.publicKey == nil {
		if _, err := c.Init(ctx); err != nil {
			return nil, err
		}
	}
	session := c.session
	publicKey := c.publicKey

	innerJSON, err := compactJSON(inner)
	if err != nil {
		return nil, newError(ErrUnknown, "encode sealed payload failed", err)
	}

	sealed, err := crypto.SealAESGCM(session.AESKey, innerJSON)
	if err != nil {
		return nil, newError(ErrUnknown, "seal payload failed", err)
	}

	reqBody := map[string]any{
		"sessionId":     session.SessionID,
		"ivB64":         sealed.IVB64,
		"ciphertextB64": sealed.CiphertextB64,
		"tagB64":        sealed.TagB64,
	}

	_, envelope, err := c.httpPost(ctx, c.apiBaseURL+"/api/v1/"+path, reqBody)
	if err != nil {
		return nil, newError(ErrNetwork, path+" request failed", err)
	}

	ivB64, _ := envelope["ivB64"].(string)
	ciphertextB64, _ := envelope["ciphertextB64"].(string)
	tagB64, _ := envelope["tagB64"].(string)
	signatureB64, _ := envelope["signatureB64"].(string)

	if ivB64 == "" || ciphertextB64 == "" || tagB64 == "" || signatureB64 == "" {
		if code, _ := envelope["code"].(string); code == "SESSION_EXPIRED" {
			c.ClearSession()
		}
		msg := "invalid " + path + " response"
		if e, ok := envelope["error"].(string); ok && e != "" {
			msg = e
		}
		serverCode, _ := envelope["code"].(string)
		errCode := ErrValidateResponseInvalid
		if strings.HasPrefix(path, "client/") {
			errCode = ErrAuthFailed
		}
		return nil, newErrorWithServerCode(errCode, msg, serverCode, nil)
	}

	plainBytes, err := crypto.OpenAESGCM(session.AESKey, map[string]string{
		"ivB64":         ivB64,
		"ciphertextB64": ciphertextB64,
		"tagB64":        tagB64,
	})
	if err != nil {
		errCode := ErrValidateResponseInvalid
		if strings.HasPrefix(path, "client/") {
			errCode = ErrAuthFailed
		}
		return nil, newError(errCode, "decrypt "+path+" response failed", err)
	}

	plaintext, err := decodeJSONObject(plainBytes)
	if err != nil {
		errCode := ErrValidateResponseInvalid
		if strings.HasPrefix(path, "client/") {
			errCode = ErrAuthFailed
		}
		return nil, newError(errCode, "invalid "+path+" plaintext JSON", err)
	}

	ok, err := crypto.VerifySignature(publicKey, plaintext, signatureB64)
	if err != nil {
		return nil, newError(ErrResponseSignatureInvalid, "response signature verification failed", err)
	}
	if !ok {
		return nil, newError(ErrResponseSignatureInvalid, "response signature verification failed", nil)
	}

	if sid, _ := plaintext["sessionId"].(string); sid != session.SessionID {
		return nil, newError(ErrSessionMismatch, "sessionId mismatch", nil)
	}

	ts, err := asInt64(plaintext["timestamp"])
	if err != nil {
		errCode := ErrValidateResponseInvalid
		if strings.HasPrefix(path, "client/") {
			errCode = ErrAuthFailed
		}
		return nil, newError(errCode, "invalid response timestamp", err)
	}
	if abs64(time.Now().Unix()-ts) > crypto.ClockSkewSeconds {
		return nil, newError(ErrClockSkew, "response clock skew", nil)
	}

	if code, _ := plaintext["code"].(string); code == "SESSION_EXPIRED" {
		c.ClearSession()
	}

	return plaintext, nil
}

// Validate sealed-validates a license key.
// Pass an empty hwid to omit the HWID field (web clients). When present, HWID lock/mismatch/ban apply.
// Always decrypts then verifies the Ed25519 signature before trusting success.
func (c *Client) Validate(ctx context.Context, licenseKey, hwid string) (*ValidateResult, error) {
	nonce := make([]byte, crypto.ValidateNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, newError(ErrUnknown, "generate validate nonce failed", err)
	}

	inner := map[string]any{
		"licenseKey": licenseKey,
		"nonce":      crypto.BytesToBase64(nonce),
		"timestamp":  time.Now().Unix(),
		"v":          crypto.ProtocolVersion,
	}
	if hwid != "" {
		inner["hwid"] = hwid
	}

	plaintext, err := c.sealedRpc(ctx, "licenses/validate", inner)
	if err != nil {
		return nil, err
	}

	ts, err := asInt64(plaintext["timestamp"])
	if err != nil {
		return nil, newError(ErrValidateResponseInvalid, "invalid response timestamp", err)
	}

	success, _ := plaintext["success"].(bool)
	code, _ := plaintext["code"].(string)
	message, _ := plaintext["message"].(string)

	return &ValidateResult{
		Success:          success,
		Code:             code,
		Message:          message,
		Status:           optionalString(plaintext["status"]),
		ExpiresAt:        optionalString(plaintext["expiresAt"]),
		SubscriptionTier: asIntDefault(plaintext["subscriptionTier"], 0),
		Timestamp:        ts,
	}, nil
}

// Register creates a user account via sealed POST /api/v1/client/register.
// Business failures return ClientAuthResult with Success=false and server Code/Error (from message).
func (c *Client) Register(ctx context.Context, opts RegisterOptions) (*ClientAuthResult, error) {
	fields := map[string]any{
		"username": opts.Username,
		"password": opts.Password,
	}
	if opts.Email != "" {
		fields["email"] = opts.Email
	}
	if opts.LicenseKey != "" {
		fields["licenseKey"] = opts.LicenseKey
	}
	if opts.HWID != "" {
		fields["hwid"] = opts.HWID
	}
	return c.clientAuth(ctx, "register", fields)
}

// Login authenticates via sealed POST /api/v1/client/login.
func (c *Client) Login(ctx context.Context, opts LoginOptions) (*ClientAuthResult, error) {
	fields := map[string]any{
		"username": opts.Username,
		"password": opts.Password,
	}
	if opts.HWID != "" {
		fields["hwid"] = opts.HWID
	}
	return c.clientAuth(ctx, "login", fields)
}

// Upgrade links a higher-tier license via sealed POST /api/v1/client/upgrade.
// Sends username + licenseKey only (no password).
func (c *Client) Upgrade(ctx context.Context, opts UpgradeOptions) (*ClientAuthResult, error) {
	fields := map[string]any{
		"username":   opts.Username,
		"licenseKey": opts.LicenseKey,
	}
	if opts.HWID != "" {
		fields["hwid"] = opts.HWID
	}
	return c.clientAuth(ctx, "upgrade", fields)
}

func (c *Client) clientAuth(ctx context.Context, path string, fields map[string]any) (*ClientAuthResult, error) {
	nonce := make([]byte, crypto.ValidateNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, newError(ErrUnknown, "generate auth nonce failed", err)
	}

	inner := make(map[string]any, len(fields)+3)
	for k, v := range fields {
		inner[k] = v
	}
	inner["nonce"] = crypto.BytesToBase64(nonce)
	inner["timestamp"] = time.Now().Unix()
	inner["v"] = crypto.ProtocolVersion

	plaintext, err := c.sealedRpc(ctx, "client/"+path, inner)
	if err != nil {
		return nil, err
	}

	success, _ := plaintext["success"].(bool)
	if !success {
		msg := path + " failed"
		if m, ok := plaintext["message"].(string); ok && m != "" {
			msg = m
		}
		code, _ := plaintext["code"].(string)
		return &ClientAuthResult{
			Success: false,
			Code:    code,
			Error:   msg,
		}, nil
	}

	sessionToken := stringField(plaintext, "sessionToken")
	expiresAt := stringField(plaintext, "expiresAt")
	userObj, hasUser := plaintext["user"].(map[string]any)
	sessObj, hasSession := plaintext["session"].(map[string]any)
	if sessionToken == "" || expiresAt == "" || !hasUser || userObj == nil || !hasSession || sessObj == nil {
		return nil, newError(ErrAuthFailed, "invalid "+path+" success response", nil)
	}

	return parseClientAuthSuccess(plaintext)
}

func parseClientAuthSuccess(resp map[string]any) (*ClientAuthResult, error) {
	result := &ClientAuthResult{
		Success:      true,
		SessionToken: stringField(resp, "sessionToken"),
		ExpiresAt:    stringField(resp, "expiresAt"),
	}

	if userObj, ok := resp["user"].(map[string]any); ok && userObj != nil {
		result.User = &ClientUser{
			ID:            stringField(userObj, "id"),
			Username:      stringField(userObj, "username"),
			Email:         optionalString(userObj["email"]),
			ApplicationID: stringField(userObj, "applicationId"),
		}
	}

	if lic, ok := resp["license"].(map[string]any); ok && lic != nil {
		result.License = &ClientLicense{
			ID:               stringField(lic, "id"),
			Status:           stringField(lic, "status"),
			ExpiresAt:        optionalString(lic["expiresAt"]),
			SubscriptionTier: asIntDefault(lic["subscriptionTier"], 0),
		}
	}

	if sess, ok := resp["session"].(map[string]any); ok && sess != nil {
		result.Session = &ClientSessionInfo{
			IP:   stringField(sess, "ip"),
			HWID: optionalString(sess["hwid"]),
		}
	}

	return result, nil
}

func defaultHTTPPost(ctx context.Context, url string, body map[string]any) (int, map[string]any, error) {
	payload, err := compactJSON(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return res.StatusCode, nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return res.StatusCode, map[string]any{}, nil
	}
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return res.StatusCode, map[string]any{}, nil
	}
	return res.StatusCode, obj, nil
}

func compactJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	// Encoder adds a trailing newline; strip it for wire compactness parity.
	b := bytes.TrimRight(buf.Bytes(), "\n")
	return b, nil
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return map[string]any{}, nil
	}
	return obj, nil
}

func asInt64(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		return n.Int64()
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	case float64:
		return int64(n), nil
	default:
		return 0, fmt.Errorf("not an integer: %T", v)
	}
}

func asIntDefault(v any, def int) int {
	if v == nil {
		return def
	}
	n, err := asInt64(v)
	if err != nil {
		return def
	}
	return int(n)
}

func abs64(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

func optionalString(v any) *string {
	if v == nil {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		return nil
	}
	return &s
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}
