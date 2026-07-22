package sdkey

// Test-only helpers for package sdkey_test.

// SetReadRawMachineIDForTest overrides the OS machine-id reader.
// Pass nil to restore the platform default.
func SetReadRawMachineIDForTest(fn func() (string, error)) {
	if fn == nil {
		readRawMachineID = platformReadRawMachineID
		return
	}
	readRawMachineID = fn
}

// ParseIOPlatformUUIDForTest exposes parseIOPlatformUUID for unit tests.
func ParseIOPlatformUUIDForTest(output string) (string, bool) {
	return parseIOPlatformUUID(output)
}
