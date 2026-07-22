//go:build !windows && !linux && !darwin

package sdkey

import (
	"fmt"
	"runtime"
)

func platformReadRawMachineID() (string, error) {
	return "", newError(
		ErrHWIDUnavailable,
		fmt.Sprintf("Unsupported platform for hardware ID: %s", runtime.GOOS),
		nil,
	)
}
