//go:build linux

package sdkey

import (
	"os"
	"strings"
)

var linuxMachineIDPaths = []string{
	"/etc/machine-id",
	"/var/lib/dbus/machine-id",
}

func platformReadRawMachineID() (string, error) {
	var errors []string
	for _, path := range linuxMachineIDPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			errors = append(errors, path+": "+err.Error())
			continue
		}
		return string(data), nil
	}
	detail := "no paths available"
	if len(errors) > 0 {
		detail = strings.Join(errors, "; ")
	}
	return "", newError(ErrHWIDUnavailable, "Failed to read Linux machine-id ("+detail+")", nil)
}
