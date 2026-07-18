// Minimal usage example. Replace placeholders with values from the SDKey dashboard.
//
//	go run ./examples/basic
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/SDKeyDev/sdkey-go"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	client := sdkey.NewClient(sdkey.ClientOptions{
		APIBaseURL:      envOr("SDKEY_API_BASE_URL", "https://api.sdkey.dev"),
		AppID:           envOr("SDKEY_APP_ID", "00000000-0000-0000-0000-000000000000"),
		AppPublicKeyB64: envOr("SDKEY_APP_PUBLIC_KEY_B64", ""),
	})

	licenseKey := envOr("SDKEY_LICENSE_KEY", "SDKY-XXXX-XXXX-XXXX-XXXX")
	hwid := envOr("SDKEY_HWID", "example-machine-1")

	result, err := client.Validate(context.Background(), licenseKey, hwid)
	if err != nil {
		if se, ok := err.(*sdkey.Error); ok {
			fmt.Fprintf(os.Stderr, "[%s] %s\n", se.Code, se.Message)
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
	fmt.Printf("%+v\n", result)
}
