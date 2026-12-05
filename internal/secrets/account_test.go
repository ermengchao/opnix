package secrets

import (
	"errors"
	"github.com/ermengchao/opnix/internal/config"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestAccountContinuesEntriesWithoutOverwritingFailures(t *testing.T) {
	for _, continueOnError := range []bool{false, true} {
		t.Run(strconv.FormatBool(continueOnError), func(t *testing.T) {
			directory := t.TempDir()
			oldPath := filepath.Join(directory, "missing")
			if err := os.WriteFile(oldPath, []byte("old-valid-content"), 0400); err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{Account: "A", ErrorHandling: &config.ErrorHandling{ContinueOnError: continueOnError}, Secrets: []config.Secret{
				{Path: oldPath, Reference: "op://Vault/Missing/field"},
				{Path: filepath.Join(directory, "nested/new"), Reference: "op://Vault/Good/field", Mode: "0400"},
				{Path: filepath.Join(directory, "binary"), Reference: "op://Vault/Document/data", Kind: config.SecretKindFile, Mode: "0400"},
			}}
			client := &mockClient{allowPartial: true, secrets: map[string]string{"op://Vault/Good/field": "new-valid-content"}, files: map[string][]byte{"op://Vault/Document/data": {0, 255, 1, 0}}}
			result, err := NewProcessor(client, directory).Process(cfg)
			if err == nil {
				t.Fatal("a missing reference must remain a failure")
			}
			expected := 0
			if continueOnError {
				expected = 2
			}
			if result.ProcessedCount != expected {
				t.Fatalf("processed %d, want %d", result.ProcessedCount, expected)
			}
			old, err := os.ReadFile(oldPath)
			if err != nil || string(old) != "old-valid-content" {
				t.Fatalf("existing secret damaged: %q %v", old, err)
			}
			if continueOnError {
				binary, err := os.ReadFile(filepath.Join(directory, "binary"))
				if err != nil || string(binary) != string([]byte{0, 255, 1, 0}) {
					t.Fatalf("binary changed: %v", err)
				}
			}
		})
	}
}

func TestAtomicWritePreservesOldFileOnOwnershipFailure(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "password")
	if err := os.WriteFile(path, []byte("old-valid-content"), 0600); err != nil {
		t.Fatal(err)
	}
	processor := NewProcessor(nil, directory)
	err := processor.writeAtomic(path, []byte("new-sensitive-content"), 0400, "opnix-user-does-not-exist-000", "", "test")
	if err == nil {
		t.Fatal("expected missing owner failure")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "old-valid-content" {
		t.Fatalf("old file damaged: %q %v", data, err)
	}
	files, err := os.ReadDir(directory)
	if err != nil || len(files) != 1 {
		t.Fatalf("temporary secret files left behind: %v %v", files, err)
	}
}

func TestAtomicWriteOwnerPrimaryGroupAndMode(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "password")
	if err := NewProcessor(nil, filepath.Dir(path)).writeAtomic(path, []byte("value"), 0400, current.Username, "", "test"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	expectedUID, _ := strconv.Atoi(current.Uid)
	expectedGID, _ := strconv.Atoi(current.Gid)
	stat := info.Sys().(*syscall.Stat_t)
	if info.Mode().Perm() != 0400 || int(stat.Uid) != expectedUID || int(stat.Gid) != expectedGID {
		t.Fatalf("wrong owner/group/mode: %v", info)
	}
}

func TestDestinationCollisionsAndExistingSymlinks(t *testing.T) {
	directory := t.TempDir()
	processor := NewProcessor(nil, directory)
	for _, pair := range [][2]config.Secret{
		{{Path: "same"}, {Path: "same"}},
		{{Path: "file"}, {Path: "file/child"}},
		{{Path: "one", Symlinks: []string{filepath.Join(directory, "two")}}, {Path: "two"}},
	} {
		if err := processor.validateDestinations(pair[:]); err == nil {
			t.Fatalf("accepted conflicting paths: %#v", pair)
		}
	}
	original := filepath.Join(directory, "original")
	link := filepath.Join(directory, "link")
	if err := os.WriteFile(original, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, link); err != nil {
		t.Fatal(err)
	}
	if err := processor.writeAtomic(link, []byte("replacement"), 0400, "", "", "test"); err == nil {
		t.Fatal("accepted secret destination symlink")
	}
	data, err := os.ReadFile(original)
	if err != nil || string(data) != "unchanged" {
		t.Fatal("followed secret destination symlink")
	}
	if err := processor.createSymlinks(original, []string{original}, "test"); err == nil {
		t.Fatal("overwrote an existing regular file with symlink")
	}
	if err := processor.createSymlinks(original, []string{link}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); errors.Is(err, os.ErrNotExist) {
		t.Fatal("symlink disappeared")
	}
}

func TestAccountPathsDetectCrossAccountFilesystemAliases(t *testing.T) {
	directory := t.TempDir()
	real := filepath.Join(directory, "real")
	alias := filepath.Join(directory, "alias")
	if err := os.Mkdir(real, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	if err := validateAccountPaths([]string{filepath.Join(real, "same"), filepath.Join(alias, "same")}, nil); err == nil {
		t.Fatal("accepted cross-account alias collision")
	}
	if err := validateAccountPaths([]string{filepath.Join(real, "token")}, []string{filepath.Join(alias, "token")}); err == nil {
		t.Fatal("accepted credential overwrite through alias")
	}
}
