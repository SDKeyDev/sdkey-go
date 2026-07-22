package sdkey

import "fmt"

// ErrorCode identifies protocol / transport failures (not license denials).
type ErrorCode string

const (
	ErrInitFailed               ErrorCode = "INIT_FAILED"
	ErrHelloSignatureInvalid    ErrorCode = "HELLO_SIGNATURE_INVALID"
	ErrValidateResponseInvalid  ErrorCode = "VALIDATE_RESPONSE_INVALID"
	ErrResponseSignatureInvalid ErrorCode = "RESPONSE_SIGNATURE_INVALID"
	ErrSessionMismatch          ErrorCode = "SESSION_MISMATCH"
	ErrClockSkew                ErrorCode = "CLOCK_SKEW"
	ErrAuthFailed               ErrorCode = "AUTH_FAILED"
	ErrNetwork                  ErrorCode = "NETWORK"
	ErrHWIDUnavailable          ErrorCode = "HWID_UNAVAILABLE"
	ErrUnknown                  ErrorCode = "UNKNOWN"
)

// Error is a protocol or transport failure.
// License denials (banned, HWID mismatch, etc.) return ValidateResult, not Error.
// Client auth business failures return ClientAuthResult with Success=false, not Error.
type Error struct {
	Code       ErrorCode
	Message    string
	ServerCode string // API response "code" when present (e.g. APP_OUTDATED)
	Cause      error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func newError(code ErrorCode, message string, cause error) *Error {
	return &Error{Code: code, Message: message, Cause: cause}
}

func newErrorWithServerCode(code ErrorCode, message, serverCode string, cause error) *Error {
	return &Error{Code: code, Message: message, ServerCode: serverCode, Cause: cause}
}
