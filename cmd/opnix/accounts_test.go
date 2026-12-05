package main

import (
	"errors"
	"github.com/ermengchao/opnix/internal/config"
	"github.com/ermengchao/opnix/internal/secrets"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type accountClient struct {
	fail  bool
	value string
}

func (c accountClient) ResolveSecrets(refs []string) (map[string]string, error) {
	if c.fail {
		return nil, errors.New("mock provider unavailable")
	}
	out := map[string]string{}
	for _, ref := range refs {
		out[ref] = c.value
	}
	return out, nil
}
func (c accountClient) ResolveFiles([]string) (map[string][]byte, error) {
	return nil, errors.New("unexpected binary request")
}

type accountServiceManager struct{ paths map[string]string }

func (m *accountServiceManager) ProcessSecretChanges(_ []config.Secret, paths map[string]string) error {
	m.paths = paths
	return nil
}

func TestAccountCommandsUseSelectedTokenAndContinueIndependently(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.json")
	if err := os.WriteFile(configPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "unrelated")
	for _, name := range []string{"A", "B"} {
		command := newSecretCommand()
		command.configFile = configPath
		command.outputDir = filepath.Join(directory, name)
		command.tokenFile = filepath.Join(directory, name+"-token")
		if err := os.WriteFile(command.tokenFile, []byte("fixture-token"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{Auth: &config.Auth{TokenFile: command.tokenFile}, Account: name, ErrorHandling: &config.ErrorHandling{}, SystemdIntegration: config.SystemdIntegration{Enable: true}, Secrets: []config.Secret{{Path: "same", Reference: "op://Same/Item/field"}}}
		command.loadConfig = func(string) (*config.Config, error) { return cfg, nil }
		command.newClient = func(string) (secrets.SecretClient, error) {
			t.Fatal("legacy credential resolver selected for account")
			return nil, nil
		}
		command.newAccountClient = func(path string, retries int) (secrets.SecretClient, error) {
			if path != filepath.Join(directory, name+"-token") || retries != 0 {
				t.Fatalf("wrong account credentials: %s %d", path, retries)
			}
			return accountClient{fail: name == "A", value: name}, nil
		}
		manager := &accountServiceManager{}
		command.systemdFactory = func(config.SystemdIntegration) (systemdManager, error) { return manager, nil }
		err := command.Run()
		if name == "A" {
			if err == nil || !strings.Contains(err.Error(), `account "A"`) {
				t.Fatalf("missing account error context: %v", err)
			}
			if len(manager.paths) != 0 {
				t.Fatal("failed account notified services")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(command.outputDir, "same"))
		if err != nil || string(data) != "B" {
			t.Fatalf("second account blocked by first: %q %v", data, err)
		}
	}
}

func TestDesktopCommandDoesNotRequireTokenOrSystemManager(t *testing.T) {
	directory := t.TempDir()
	command := newSecretCommand()
	command.configFile = filepath.Join(directory, "config.json")
	command.outputDir = filepath.Join(directory, "output")
	if err := os.WriteFile(command.configFile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Account: "desktop", Auth: &config.Auth{Type: "desktop", Account: "fixture-uuid", User: "alice"}, ErrorHandling: &config.ErrorHandling{}, Secrets: []config.Secret{{Path: "password", Reference: "op://Example/Item/field"}}}
	command.loadConfig = func(string) (*config.Config, error) { return cfg, nil }
	command.validateDesktopUser = func(user string) error {
		if user != "alice" {
			t.Fatalf("wrong user: %q", user)
		}
		return nil
	}
	command.newClient = func(string) (secrets.SecretClient, error) { t.Fatal("used legacy token resolver"); return nil, nil }
	command.newAccountClient = func(string, int) (secrets.SecretClient, error) {
		t.Fatal("used account token resolver")
		return nil, nil
	}
	command.newDesktopClient = func(account, user string, retries int) (secrets.SecretClient, error) {
		if account != "fixture-uuid" || user != "alice" || retries != 0 {
			t.Fatal("desktop selection mismatch")
		}
		return accountClient{value: "desktop-fixture"}, nil
	}
	command.systemdFactory = func(config.SystemdIntegration) (systemdManager, error) {
		t.Fatal("desktop attempted system service operations")
		return nil, nil
	}
	if err := command.Run(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(command.outputDir, "password"))
	if err != nil || string(data) != "desktop-fixture" {
		t.Fatalf("wrong secret content: %q %v", data, err)
	}
}
