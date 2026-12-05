package systemd

import (
	"fmt"
	"github.com/ermengchao/opnix/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func platformFixture(t *testing.T, platform string) (*Manager, string, string) {
	t.Helper()
	directory := t.TempDir()
	binary := filepath.Join(directory, "service-control")
	logPath := filepath.Join(directory, "commands")
	failPath := filepath.Join(directory, "fail")
	script := `#!/bin/sh
case "$1" in
  show) printf 'ActiveState=active\nSubState=running\nResult=success\n'; exit 0;;
  print) printf 'state = running\n'; exit 0;;
esac
printf '%s\n' "$*" >> "$OPNIX_TEST_LOG"
if test -f "$OPNIX_TEST_FAIL"; then exit 1; fi
`
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPNIX_TEST_LOG", logPath)
	t.Setenv("OPNIX_TEST_FAIL", failPath)
	store, err := NewHashStore(filepath.Join(directory, "state/hashes.json"))
	if err != nil {
		t.Fatal(err)
	}
	return &Manager{platform: platform, systemctl: binary, hashStore: store, config: config.SystemdIntegration{
		Enable: true, Platform: platform, RestartOnChange: true, ChangeDetection: config.ChangeDetection{Enable: true}, ErrorHandling: config.ErrorHandling{MaxRetries: 0},
	}}, logPath, failPath
}

func TestPlatformChangesDeduplicateAndRetryUncommittedHashes(t *testing.T) {
	for _, platform := range []string{"systemd", "launchd"} {
		t.Run(platform, func(t *testing.T) {
			manager, logPath, failPath := platformFixture(t, platform)
			var declarations []config.Secret
			paths := map[string]string{}
			for i, name := range []string{"one", "two"} {
				path := filepath.Join(t.TempDir(), name)
				if err := os.WriteFile(path, []byte("initial"), 0400); err != nil {
					t.Fatal(err)
				}
				declarations = append(declarations, config.Secret{Path: path, Services: []interface{}{"test-service"}})
				paths[fmt.Sprintf("secret[%d]:%s", i, path)] = path
			}
			for iteration := 0; iteration < 2; iteration++ {
				if err := manager.ProcessSecretChanges(declarations, paths); err != nil {
					t.Fatal(err)
				}
			}
			log, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if len(strings.Split(strings.TrimSpace(string(log)), "\n")) != 1 {
				t.Fatalf("unchanged or duplicate secrets restarted service: %s", log)
			}
			want := "--no-block try-restart test-service\n"
			if platform == "launchd" {
				want = "kickstart -k system/test-service\n"
			}
			if string(log) != want {
				t.Fatalf("wrong platform operation: %q", log)
			}
			for _, path := range paths {
				if err := os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("changed"), 0400); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(failPath, nil, 0600); err != nil {
				t.Fatal(err)
			}
			old, err := os.ReadFile(manager.hashStore.filePath)
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.ProcessSecretChanges(declarations, paths); err == nil {
				t.Fatal("service failure was hidden")
			}
			disk, err := os.ReadFile(manager.hashStore.filePath)
			if err != nil || string(disk) != string(old) {
				t.Fatal("hashes committed despite failed service operation")
			}
			if err := os.Remove(failPath); err != nil {
				t.Fatal(err)
			}
			if err := manager.ProcessSecretChanges(declarations, paths); err != nil {
				t.Fatal(err)
			}
			log, err = os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Count(string(log), "\n") != 3 {
				t.Fatalf("failed notification was not retried once: %s", log)
			}
			info, err := os.Stat(manager.hashStore.filePath)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("hashes must stay private")
			}
		})
	}
}

func TestPlatformSignalsAndPartialFailures(t *testing.T) {
	for _, platform := range []string{"systemd", "launchd"} {
		t.Run(platform, func(t *testing.T) {
			manager, logPath, _ := platformFixture(t, platform)
			if err := manager.executeServiceAction(ServiceAction{Name: "test-service", Signal: "SIGHUP"}); err != nil {
				t.Fatal(err)
			}
			log, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			want := "--no-block kill --signal=SIGHUP test-service\n"
			if platform == "launchd" {
				want = "kill SIGHUP system/test-service\n"
			}
			if string(log) != want {
				t.Fatalf("incorrect signal adapter: %s", log)
			}
			if err := os.Remove(logPath); err != nil {
				t.Fatal(err)
			}
			if err := manager.ProcessSecretChanges([]config.Secret{{Path: "/missing", Services: []interface{}{"must-not-restart"}}}, map[string]string{}); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(logPath); !os.IsNotExist(err) {
				t.Fatal("notified a secret which failed to publish")
			}
		})
	}
}
