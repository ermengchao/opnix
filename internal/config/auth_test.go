package config

import "testing"

func TestAuthModesAndRequiredFields(t *testing.T) {
	for _, test := range []struct {
		name  string
		auth  Auth
		valid bool
	}{
		{"default token", Auth{TokenFile: "/etc/opnix/personal/token"}, true},
		{"explicit token", Auth{Type: "token", TokenFile: "/etc/token"}, true},
		{"missing token", Auth{}, false},
		{"relative token", Auth{TokenFile: "token"}, false},
		{"token desktop fields", Auth{TokenFile: "/etc/token", Account: "account"}, false},
		{"desktop", Auth{Type: "desktop", Account: "account", User: "alice"}, true},
		{"desktop missing account", Auth{Type: "desktop", User: "alice"}, false},
		{"desktop missing user", Auth{Type: "desktop", Account: "account"}, false},
		{"desktop token", Auth{Type: "desktop", Account: "account", User: "alice", TokenFile: "/etc/token"}, false},
		{"desktop root", Auth{Type: "desktop", Account: "account", User: "root"}, false},
		{"unknown", Auth{Type: "other"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.auth.Validate()
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v err=%v", test.valid, err)
			}
		})
	}
}

func TestDesktopRejectsPrivilegedOperations(t *testing.T) {
	cfg := &Config{Auth: &Auth{Type: "desktop", Account: "fixture", User: "alice"}, Secrets: []Secret{{Owner: "bob"}}}
	if err := cfg.ValidateAuth(); err == nil {
		t.Fatal("accepted another user's file owner")
	}
	cfg.Secrets[0].Owner = "alice"
	cfg.SystemdIntegration.Enable = true
	if err := cfg.ValidateAuth(); err == nil {
		t.Fatal("accepted system service manager")
	}
	cfg.SystemdIntegration.Enable = false
	cfg.Secrets[0].Services = []string{"caddy"}
	if err := cfg.ValidateAuth(); err == nil {
		t.Fatal("accepted system service action")
	}
	cfg.Secrets[0].Services = nil
	if err := cfg.ValidateAuth(); err != nil {
		t.Fatal(err)
	}
	if err := (&Config{Account: "old-account"}).ValidateAuth(); err == nil {
		t.Fatal("accepted old account config without auth")
	}
}
