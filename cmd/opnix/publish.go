package main

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/ermengchao/opnix/internal/config"
	"github.com/ermengchao/opnix/internal/secrets"
	"github.com/ermengchao/opnix/internal/systemd"
)

const maxPublishPayload = 128 << 20

type publishValues struct {
	Fields map[string]string
	Files  map[string][]byte
}

func (v publishValues) ResolveSecrets([]string) (map[string]string, error) { return v.Fields, nil }
func (v publishValues) ResolveFiles([]string) (map[string][]byte, error)   { return v.Files, nil }

func (v publishValues) validate(entries []config.Secret) error {
	for _, entry := range entries {
		var found bool
		if entry.Kind == config.SecretKindFile {
			_, found = v.Files[entry.Reference]
		} else {
			_, found = v.Fields[entry.Reference]
		}
		if !found {
			return fmt.Errorf("desktop refresh returned no value for %q", entry.Name)
		}
	}
	return nil
}

func publishDesktopSecrets(client secrets.SecretClient, publish *config.DesktopPublish) error {
	cfg, err := config.Load(publish.Config)
	if err != nil {
		return err
	}
	var fields, files []string
	for _, entry := range cfg.Secrets {
		if entry.Kind == config.SecretKindFile {
			files = append(files, entry.Reference)
		} else {
			fields = append(fields, entry.Reference)
		}
	}
	var values publishValues
	if len(fields) > 0 {
		values.Fields, err = client.ResolveSecrets(fields)
		if err != nil {
			return fmt.Errorf("cannot refresh desktop system secret fields: %w", err)
		}
	}
	if len(files) > 0 {
		values.Files, err = client.ResolveFiles(files)
		if err != nil {
			return fmt.Errorf("cannot refresh desktop system secret files: %w", err)
		}
	}
	if err := values.validate(cfg.Secrets); err != nil {
		return err
	}
	payload, err := json.Marshal(values)
	if err != nil {
		return err
	}
	if len(payload) > maxPublishPayload {
		return fmt.Errorf("desktop system secret payload exceeds %d bytes", maxPublishPayload)
	}
	command := exec.Command(publish.Command)
	command.Stdin = bytes.NewReader(payload)
	command.Stdout = os.Stderr
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("cannot publish desktop system secrets: %w", err)
	}
	return nil
}

type publishCommand struct {
	fs         *flag.FlagSet
	configFile string
	outputDir  string
}

func newPublishCommand() *publishCommand {
	c := &publishCommand{fs: flag.NewFlagSet("publish", flag.ContinueOnError)}
	c.fs.StringVar(&c.configFile, "config", "", "Absolute path to the system configuration")
	c.fs.StringVar(&c.outputDir, "output", "", "Absolute output directory")
	return c
}

func (c *publishCommand) Name() string { return c.fs.Name() }

func (c *publishCommand) Init(args []string) error {
	if err := c.fs.Parse(args); err != nil {
		return err
	}
	if c.fs.NArg() != 0 || !filepath.IsAbs(c.configFile) || !filepath.IsAbs(c.outputDir) {
		return fmt.Errorf("publish requires absolute -config and -output paths")
	}
	return nil
}

func (c *publishCommand) Run() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("publish must run as root")
	}
	return c.publish(os.Stdin)
}

func (c *publishCommand) publish(input io.Reader) error {
	cfg, err := config.Load(c.configFile)
	if err != nil {
		return err
	}
	if cfg.Auth != nil || cfg.ErrorHandling == nil {
		return fmt.Errorf("invalid desktop system secret publisher configuration")
	}
	payload, err := io.ReadAll(io.LimitReader(input, maxPublishPayload+1))
	if err != nil {
		return err
	}
	var values publishValues
	if len(payload) > maxPublishPayload || json.Unmarshal(payload, &values) != nil {
		return fmt.Errorf("invalid or oversized desktop system secret payload")
	}
	if err := values.validate(cfg.Secrets); err != nil {
		return err
	}
	if err := os.MkdirAll(c.outputDir, 0755); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(c.outputDir, ".publish.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	result, processErr := secrets.NewProcessor(values, c.outputDir).Process(cfg)
	if result == nil {
		return processErr
	}
	return stderrors.Join(processErr, notifyServices(cfg, result.SecretPaths, func(integration config.SystemdIntegration) (systemdManager, error) {
		return systemd.NewManager(integration)
	}))
}
