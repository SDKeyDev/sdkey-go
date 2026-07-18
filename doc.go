// Package sdkey is the official Go client for SDKey license authentication.
//
// It implements the sealed session protocol (Ed25519-verified handshake,
// HKDF session keys, AES-256-GCM validate envelopes) and plaintext
// register/login/upgrade client auth. See PROTOCOL.md.
package sdkey
