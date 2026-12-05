package onepass

import (
	"context"
	"errors"
	opErrors "github.com/ermengchao/opnix/internal/errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAccountCredentialsAreIsolated(t *testing.T) {
	original := newSDKClient
	t.Cleanup(func() { newSDKClient = original })
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "unrelated-environment-token")
	newSDKClient = func(_ context.Context, token string) (sdkAPIs, error) {
		if token == "bad-token" {
			return sdkAPIs{}, errors.New("401 invalid token: " + token)
		}
		if token != "token-A" && token != "token-B" {
			t.Fatalf("unexpected credential source: %q", token)
		}
		return sdkAPIs{secrets: fakeSecretsAPI{resolve: func(context.Context, string) (string, error) { return token, nil }}}, nil
	}
	directory := t.TempDir()
	for _, token := range []string{"token-A", "bad-token", "token-B"} {
		path := filepath.Join(directory, token)
		if err := os.WriteFile(path, []byte(token), 0600); err != nil {
			t.Fatal(err)
		}
		client, err := NewAccountClient(path, 0)
		if token == "bad-token" {
			if err == nil || strings.Contains(err.Error(), token) {
				t.Fatalf("authentication must fail without leaking token: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		value, err := client.ResolveSecret("op://Same/Item/field")
		if err != nil || value != token {
			t.Fatalf("accounts shared a credential/client: %q %v", value, err)
		}
	}
	if _, err := NewAccountClient(filepath.Join(directory, "missing"), 0); err == nil {
		t.Fatal("inherited environment token bypassed missing account token")
	}
}

func TestAccountRetryBoundsAndRedaction(t *testing.T) {
	originalClient, originalSleep := newSDKClient, retrySleep
	t.Cleanup(func() { newSDKClient, retrySleep = originalClient, originalSleep })
	retrySleep = func(time.Duration) {}
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("fixture-sensitive-token"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, message string
		retries, want int
	}{
		{"transient", "network interrupted fixture-sensitive-token", 2, 3},
		{"no retries", "network interrupted fixture-sensitive-token", 0, 1},
		{"bad credentials", "401 invalid token fixture-sensitive-token", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			newSDKClient = func(context.Context, string) (sdkAPIs, error) { calls++; return sdkAPIs{}, errors.New(tc.message) }
			_, err := NewAccountClient(path, tc.retries)
			if err == nil || calls != tc.want {
				t.Fatalf("calls=%d, want %d, err=%v", calls, tc.want, err)
			}
			if strings.Contains(err.Error(), "fixture-sensitive-token") {
				t.Fatal("token leaked in error")
			}
			if tc.name == "bad credentials" {
				var provider *opErrors.ProviderError
				if !errors.As(err, &provider) || provider.Kind != opErrors.ProviderErrorAuthentication {
					t.Fatalf("unclassified authentication failure: %v", err)
				}
			}
		})
	}
}
