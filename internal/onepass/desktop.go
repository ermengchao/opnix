package onepass

import (
	"context"
	"fmt"
	"os/user"
	"strings"

	"github.com/ermengchao/opnix/internal/errors"
)

var currentDesktopUser = user.Current

// ValidateDesktopUser ensures the caller already runs in the configured user's context.
// This never switches identities, invokes sudo, or contacts the desktop application.
func ValidateDesktopUser(expected string) error {
	current, err := currentDesktopUser()
	if err != nil {
		return fmt.Errorf("cannot determine desktop runner identity: %w", err)
	}
	if expected == "" || current.Uid == "0" || current.Username != expected {
		return fmt.Errorf("desktop authentication must run as configured non-root auth.user %q", expected)
	}
	return nil
}

// NewDesktopClient uses the desktop SDK backend, never token files or environment tokens.
func NewDesktopClient(account, localUser string, maxRetries int) (*Client, error) {
	if strings.TrimSpace(account) == "" {
		return nil, fmt.Errorf("desktop authentication requires an account name or UUID")
	}
	if maxRetries < 0 || maxRetries > 10 {
		return nil, fmt.Errorf("maxRetries must be between 0 and 10")
	}
	if err := ValidateDesktopUser(localUser); err != nil {
		return nil, err
	}
	// Do not retry initialization: a user may have rejected or cancelled authorization.
	apis, err := newDesktopSDKClient(context.Background(), account)
	if err != nil {
		return nil, &errors.ProviderError{Kind: errors.ProviderErrorAuthentication, Issue: "Cannot authorize through the 1Password desktop app; open the app, enable SDK integration, and approve access as auth.user"}
	}
	return &Client{secrets: apis.secrets, vaults: apis.vaults, items: apis.items, files: apis.files, attempts: maxRetries + 1}, nil
}
