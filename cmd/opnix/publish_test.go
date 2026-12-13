package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ermengchao/opnix/internal/config"
)

func TestPublishPreservesOldSecretUntilCompletePayload(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret")
	command := publishCommand{configFile: filepath.Join(dir, "config.json"), outputDir: dir}
	const reference = "op://Example/Document/secret.bin"
	cfg := config.Config{
		ErrorHandling: &config.ErrorHandling{},
		Secrets: []config.Secret{{
			Name: "system/secret", Path: secretPath, Reference: reference, Kind: config.SecretKindFile, Mode: "0400",
		}},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(command.configFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretPath, []byte("old"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := command.publish(bytes.NewBufferString(`{"Files":{}}`)); err == nil {
		t.Fatal("incomplete payload was accepted")
	}
	if got, err := os.ReadFile(secretPath); err != nil || string(got) != "old" {
		t.Fatalf("old file was not preserved: %q, %v", got, err)
	}
	newValue := []byte{0, 1, 0xff}
	payload, err := json.Marshal(publishValues{Files: map[string][]byte{reference: newValue}})
	if err != nil {
		t.Fatal(err)
	}
	if err := command.publish(bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(secretPath); err != nil || !bytes.Equal(got, newValue) {
		t.Fatalf("unexpected binary result: %x, %v", got, err)
	}
}
