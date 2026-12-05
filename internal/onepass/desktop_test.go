package onepass

import (
	"context"
	"errors"
	"github.com/1password/onepassword-sdk-go"
	"os/user"
	"strings"
	"testing"
)

func TestDesktopSDKBackendIsCompiled(t *testing.T) {
	// Applying the option does not open the app or authenticate; the no-CGO SDK
	// implementation returns an error here instead of compiling a usable backend.
	if err := onepassword.WithDesktopAppIntegration("fixture")(&onepassword.Client{}); err != nil {
		t.Fatalf("desktop SDK backend unavailable; enable CGO: %v", err)
	}
}

func TestDesktopAuthenticationUsesAccountAndLocalUser(t *testing.T) {
	oldUser, oldDesktop, oldToken := currentDesktopUser, newDesktopSDKClient, newSDKClient
	t.Cleanup(func() { currentDesktopUser, newDesktopSDKClient, newSDKClient = oldUser, oldDesktop, oldToken })
	currentDesktopUser = func() (*user.User, error) { return &user.User{Uid: "1001", Username: "alice"}, nil }
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "must-not-be-used")
	newSDKClient = func(context.Context, string) (sdkAPIs, error) {
		t.Fatal("desktop authentication used token backend")
		return sdkAPIs{}, nil
	}
	calls := 0
	newDesktopSDKClient = func(_ context.Context, account string) (sdkAPIs, error) {
		calls++
		if account != "desktop-account-uuid" {
			t.Fatalf("wrong desktop account: %q", account)
		}
		return sdkAPIs{secrets: fakeSecretsAPI{resolve: func(context.Context, string) (string, error) { return "fixture-value", nil }}}, nil
	}
	client, err := NewDesktopClient("desktop-account-uuid", "alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	value, err := client.ResolveSecret("op://Example/Item/field")
	if err != nil || value != "fixture-value" || calls != 1 {
		t.Fatalf("unexpected desktop result: %q %v %d", value, err, calls)
	}
	if _, err := NewDesktopClient("desktop-account-uuid", "bob", 0); err == nil {
		t.Fatal("accepted another OS user's desktop context")
	}
	currentDesktopUser = func() (*user.User, error) { return &user.User{Uid: "0", Username: "root"}, nil }
	if _, err := NewDesktopClient("desktop-account-uuid", "root", 0); err == nil {
		t.Fatal("accepted root desktop runner")
	}
	if calls != 1 {
		t.Fatal("contacted SDK before checking runner identity")
	}
}

func TestDesktopAuthorizationFailureIsNotRetriedOrLeaked(t *testing.T) {
	oldUser, oldDesktop := currentDesktopUser, newDesktopSDKClient
	t.Cleanup(func() { currentDesktopUser, newDesktopSDKClient = oldUser, oldDesktop })
	currentDesktopUser = func() (*user.User, error) { return &user.User{Uid: "1001", Username: "alice"}, nil }
	calls := 0
	newDesktopSDKClient = func(context.Context, string) (sdkAPIs, error) {
		calls++
		return sdkAPIs{}, errors.New("authorization denied fixture-sensitive-content")
	}
	_, err := NewDesktopClient("fixture", "alice", 3)
	if err == nil || calls != 1 {
		t.Fatalf("authorization retry storm: %d %v", calls, err)
	}
	if strings.Contains(err.Error(), "fixture-sensitive-content") {
		t.Fatal("raw SDK error leaked")
	}
	if shouldRetryProviderError(&onepassword.DesktopSessionExpiredError{}) {
		t.Fatal("expired authorization must not be automatically retried")
	}
}
