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
		AppVersion:      envOr("SDKEY_APP_VERSION", "1.0.0"),
		AppPublicKeyB64: envOr("SDKEY_APP_PUBLIC_KEY_B64", ""),
	})

	licenseKey := envOr("SDKEY_LICENSE_KEY", "SDKY-XXXX-XXXX-XXXX-XXXX")
	// Empty HWID omits the field (web clients). Set SDKEY_HWID for desktop.
	hwid := envOr("SDKEY_HWID", "")

	result, err := client.Validate(context.Background(), licenseKey, hwid)
	if err != nil {
		if se, ok := err.(*sdkey.Error); ok {
			fmt.Fprintf(os.Stderr, "[%s] %s (server=%s)\n", se.Code, se.Message, se.ServerCode)
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
	fmt.Printf("%+v\n", result)

	if envOr("SDKEY_DEMO_LOGIN", "") == "" {
		return
	}

	auth, err := client.Login(context.Background(), sdkey.LoginOptions{
		Username: envOr("SDKEY_USERNAME", "player1"),
		Password: envOr("SDKEY_PASSWORD", ""),
		HWID:     hwid,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !auth.Success {
		fmt.Fprintf(os.Stderr, "login failed: %s %s\n", auth.Code, auth.Error)
		os.Exit(1)
	}
	fmt.Printf("login ok token=%s expires=%s\n", auth.SessionToken, auth.ExpiresAt)
}
