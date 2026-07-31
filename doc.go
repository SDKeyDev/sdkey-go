// Package sdkey is the official Go client for SDKey license authentication.
//
// It implements the sealed session protocol (Ed25519-verified handshake,
// HKDF session keys, AES-256-GCM envelopes) for validate and client auth
// (register / login / upgrade). See PROTOCOL.md.
package sdkey
