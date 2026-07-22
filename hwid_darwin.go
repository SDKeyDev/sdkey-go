//go:build darwin

package sdkey

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

func platformReadRawMachineID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			stderr := strings.TrimSpace(string(ee.Stderr))
			msg := "ioreg failed while reading IOPlatformUUID"
			if stderr != "" {
				msg += ": " + stderr
			}
			return "", newError(ErrHWIDUnavailable, msg, err)
		}
		return "", newError(ErrHWIDUnavailable, "Failed to run ioreg for IOPlatformUUID", err)
	}

	uuid, ok := parseIOPlatformUUID(string(out))
	if !ok {
		return "", newError(ErrHWIDUnavailable, "IOPlatformUUID not found in ioreg output", nil)
	}
	return uuid, nil
}
