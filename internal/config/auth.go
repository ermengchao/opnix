package config

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Auth selects an explicit account authentication method.
type Auth struct {
	Type      string `json:"type,omitempty"`
	TokenFile string `json:"tokenFile,omitempty"`
	Account   string `json:"account,omitempty"`
	User      string `json:"user,omitempty"`
}

// Method returns the selected method, defaulting to token.
func (a Auth) Method() string {
	if a.Type == "" {
		return "token"
	}
	return a.Type
}

// Validate rejects ambiguous or incomplete authentication declarations.
func (a Auth) Validate() error {
	switch a.Method() {
	case "token":
		if !filepath.IsAbs(a.TokenFile) {
			return fmt.Errorf("auth.tokenFile must be an explicit absolute runtime path for token authentication")
		}
		if a.Account != "" || a.User != "" {
			return fmt.Errorf("token authentication does not accept auth.account or auth.user")
		}
	case "desktop":
		if strings.TrimSpace(a.Account) == "" || strings.TrimSpace(a.User) == "" {
			return fmt.Errorf("desktop authentication requires auth.account and auth.user")
		}
		if a.User == "root" {
			return fmt.Errorf("desktop authentication requires a non-root local user")
		}
		if a.TokenFile != "" {
			return fmt.Errorf("desktop authentication does not accept auth.tokenFile")
		}
	default:
		return fmt.Errorf("auth.type must be token or desktop")
	}
	return nil
}

// ValidateAuth checks authentication and the desktop runner's permission boundary.
func (c *Config) ValidateAuth() error {
	if publish := c.DesktopPublish; publish != nil {
		if c.Auth == nil || c.Auth.Method() != "desktop" {
			return fmt.Errorf("desktopPublish requires desktop authentication")
		}
		if !filepath.IsAbs(publish.Config) || !filepath.IsAbs(publish.Command) {
			return fmt.Errorf("desktopPublish paths must be absolute")
		}
	}
	if c.Auth == nil {
		if c.Account != "" {
			return fmt.Errorf("account configuration requires auth; account-level tokenFile is no longer supported")
		}
		return nil // Standalone Home Manager/manual CLI input retains its existing interface.
	}
	if err := c.Auth.Validate(); err != nil {
		return err
	}
	if c.Auth.Method() == "desktop" {
		if c.SystemdIntegration.Enable {
			return fmt.Errorf("desktop authentication cannot manage system services")
		}
		for _, secret := range c.Secrets {
			if secret.Owner != "" && secret.Owner != c.Auth.User {
				return fmt.Errorf("desktop secret %q must belong to auth.user", secret.Name)
			}
			switch services := secret.Services.(type) {
			case nil:
			case []string:
				if len(services) != 0 {
					return fmt.Errorf("desktop secrets cannot manage system services")
				}
			case []interface{}:
				if len(services) != 0 {
					return fmt.Errorf("desktop secrets cannot manage system services")
				}
			case map[string]interface{}:
				if len(services) != 0 {
					return fmt.Errorf("desktop secrets cannot manage system services")
				}
			default:
				return fmt.Errorf("invalid desktop services declaration")
			}
		}
	}
	return nil
}
