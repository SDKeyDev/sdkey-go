//go:build windows

package sdkey

import "golang.org/x/sys/windows/registry"

func platformReadRawMachineID() (string, error) {
	key, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`,
		registry.QUERY_VALUE,
	)
	if err != nil {
		return "", newError(ErrHWIDUnavailable, "Failed to read Windows MachineGuid from the registry", err)
	}
	defer key.Close()

	value, _, err := key.GetStringValue("MachineGuid")
	if err != nil {
		return "", newError(ErrHWIDUnavailable, "Failed to read Windows MachineGuid from the registry", err)
	}
	if value == "" {
		return "", newError(ErrHWIDUnavailable, "Windows MachineGuid is empty", nil)
	}
	return value, nil
}
