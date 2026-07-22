package sdkey

import "regexp"

var ioPlatformUUIDPattern = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)

// parseIOPlatformUUID extracts IOPlatformUUID from ioreg -rd1 output.
func parseIOPlatformUUID(output string) (string, bool) {
	match := ioPlatformUUIDPattern.FindStringSubmatch(output)
	if match == nil {
		return "", false
	}
	return match[1], true
}
