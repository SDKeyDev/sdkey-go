package sdkey_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/SDKeyDev/sdkey-go"
)

func TestGetHardwareIDHashesTrimmedUTF8(t *testing.T) {
	t.Cleanup(restoreReadRawMachineID)

	sdkey.SetReadRawMachineIDForTest(func() (string, error) {
		return "  fixture-machine-id\n", nil
	})

	got, err := sdkey.GetHardwareID()
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte("fixture-machine-id"))
	want := hex.EncodeToString(sum[:])
	if got != want {
		t.Fatalf("GetHardwareID() = %q, want %q", got, want)
	}
	if len(got) != 64 {
		t.Fatalf("GetHardwareID() length = %d, want 64", len(got))
	}
	if got != strings.ToLower(got) {
		t.Fatalf("GetHardwareID() must be lowercase hex, got %q", got)
	}
}

func TestGetHardwareIDRejectsEmpty(t *testing.T) {
	t.Cleanup(restoreReadRawMachineID)

	sdkey.SetReadRawMachineIDForTest(func() (string, error) {
		return "   \n\t  ", nil
	})

	_, err := sdkey.GetHardwareID()
	if err == nil {
		t.Fatal("expected error for empty machine id")
	}
	var se *sdkey.Error
	if !errors.As(err, &se) {
		t.Fatalf("error type = %T, want *sdkey.Error", err)
	}
	if se.Code != sdkey.ErrHWIDUnavailable {
		t.Fatalf("Code = %q, want %q", se.Code, sdkey.ErrHWIDUnavailable)
	}
}

func TestGetHardwareIDPropagatesReaderError(t *testing.T) {
	t.Cleanup(restoreReadRawMachineID)

	sdkey.SetReadRawMachineIDForTest(func() (string, error) {
		return "", &sdkey.Error{Code: sdkey.ErrHWIDUnavailable, Message: "boom"}
	})

	_, err := sdkey.GetHardwareID()
	if err == nil {
		t.Fatal("expected error")
	}
	var se *sdkey.Error
	if !errors.As(err, &se) {
		t.Fatalf("error type = %T, want *sdkey.Error", err)
	}
	if se.Code != sdkey.ErrHWIDUnavailable {
		t.Fatalf("Code = %q, want %q", se.Code, sdkey.ErrHWIDUnavailable)
	}
	if !strings.Contains(se.Message, "boom") {
		t.Fatalf("Message = %q, want to contain boom", se.Message)
	}
}

func TestParseIOPlatformUUID(t *testing.T) {
	const sample = `+-o IOPlatformExpertDevice  <class IOPlatformExpertDevice, id 0x100000112, registered, matched, active, busy 0 (1 ms), retain 9>
    {
      "IOPlatformUUID" = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890"
      "IOPlatformSerialNumber" = "C02XXXXXX"
    }
`
	got, ok := sdkey.ParseIOPlatformUUIDForTest(sample)
	if !ok {
		t.Fatal("expected to parse IOPlatformUUID")
	}
	if got != "A1B2C3D4-E5F6-7890-ABCD-EF1234567890" {
		t.Fatalf("got %q", got)
	}

	if _, ok := sdkey.ParseIOPlatformUUIDForTest("no uuid here"); ok {
		t.Fatal("expected parse failure")
	}
}

func TestGetHardwareIDLive(t *testing.T) {
	id, err := sdkey.GetHardwareID()
	if err != nil {
		t.Fatalf("live GetHardwareID: %v", err)
	}
	if len(id) != 64 {
		t.Fatalf("live HWID length = %d, want 64", len(id))
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Fatalf("live HWID has non-hex char %q in %q", c, id)
		}
	}
}

func restoreReadRawMachineID() {
	sdkey.SetReadRawMachineIDForTest(nil)
}
