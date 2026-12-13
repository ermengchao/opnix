package main

import (
	stderrors "errors"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/ermengchao/opnix/internal/config"
	"github.com/ermengchao/opnix/internal/errors"
	"github.com/ermengchao/opnix/internal/onepass"
	"github.com/ermengchao/opnix/internal/secrets"
	"github.com/ermengchao/opnix/internal/systemd"
	"github.com/ermengchao/opnix/internal/validation"
)

const defaultTokenPath = "/etc/opnix-token"

type secretProcessor interface {
	Process(*config.Config) (*secrets.ProcessResult, error)
}

type systemdManager interface {
	ProcessSecretChanges([]config.Secret, map[string]string) error
}

type secretCommand struct {
	fs         *flag.FlagSet
	configFile string
	outputDir  string
	tokenFile  string

	loadConfig          func(string) (*config.Config, error)
	newClient           func(string) (secrets.SecretClient, error)
	newAccountClient    func(string, int) (secrets.SecretClient, error)
	newDesktopClient    func(string, string, int) (secrets.SecretClient, error)
	validateDesktopUser func(string) error
	processorFactory    func(secrets.SecretClient, string) secretProcessor
	systemdFactory      func(config.SystemdIntegration) (systemdManager, error)
}

func newSecretCommand() *secretCommand {
	sc := &secretCommand{
		fs: flag.NewFlagSet("secret", flag.ExitOnError),
	}

	sc.fs.StringVar(&sc.configFile, "config", "secrets.json", "Path to secrets configuration file")
	sc.fs.StringVar(&sc.outputDir, "output", "secrets", "Directory to store retrieved secrets")
	sc.fs.StringVar(&sc.tokenFile, "token-file", defaultTokenPath, "Path to file containing 1Password service account token")

	sc.fs.Usage = func() {
		fmt.Fprintf(sc.fs.Output(), "Usage: opnix secret [options]\n\n")
		fmt.Fprintf(sc.fs.Output(), "Retrieve and manage secrets from 1Password\n\n")
		fmt.Fprintf(sc.fs.Output(), "Options:\n")
		sc.fs.PrintDefaults()
	}

	sc.loadConfig = config.Load
	sc.newClient = func(path string) (secrets.SecretClient, error) {
		return onepass.NewClient(path)
	}
	sc.newAccountClient = func(path string, retries int) (secrets.SecretClient, error) {
		return onepass.NewAccountClient(path, retries)
	}
	sc.newDesktopClient = func(account, localUser string, retries int) (secrets.SecretClient, error) {
		return onepass.NewDesktopClient(account, localUser, retries)
	}
	sc.validateDesktopUser = onepass.ValidateDesktopUser
	sc.processorFactory = func(client secrets.SecretClient, outputDir string) secretProcessor {
		return secrets.NewProcessor(client, outputDir)
	}
	sc.systemdFactory = func(cfg config.SystemdIntegration) (systemdManager, error) {
		return systemd.NewManager(cfg)
	}

	return sc
}

func (s *secretCommand) Name() string { return s.fs.Name() }

func (s *secretCommand) Init(args []string) error {
	return s.fs.Parse(args)
}

func (s *secretCommand) Run() (runErr error) {
	account := ""
	defer func() {
		if runErr != nil && account != "" {
			runErr = fmt.Errorf("account %q: %w", account, runErr)
		}
	}()
	cfg, err := s.loadConfig(s.configFile)
	if err != nil {
		return err
	}
	account = cfg.Account
	if err := cfg.ValidateAuth(); err != nil {
		return err
	}
	desktop := cfg.Auth != nil && cfg.Auth.Method() == "desktop"
	if cfg.Auth != nil {
		tokenFlag := false
		s.fs.Visit(func(flag *flag.Flag) {
			if flag.Name == "token-file" {
				tokenFlag = true
			}
		})
		if tokenFlag {
			return fmt.Errorf("use auth.tokenFile when auth is configured; -token-file is only for standalone configurations without auth")
		}
	}
	if desktop {
		if err := s.validateDesktopUser(cfg.Auth.User); err != nil {
			return err
		}
	}
	if err := s.validatePrerequisites(cfg); err != nil {
		return err
	}
	log.Printf("Account %q: loaded configuration with %d secrets", cfg.Account, len(cfg.Secrets))
	retries := 2
	if cfg.ErrorHandling != nil {
		retries = cfg.ErrorHandling.MaxRetries
	}
	var client secrets.SecretClient
	if desktop {
		client, err = s.newDesktopClient(cfg.Auth.Account, cfg.Auth.User, retries)
	} else if cfg.Auth != nil {
		client, err = s.newAccountClient(cfg.Auth.TokenFile, retries)
	} else {
		client, err = s.newClient(s.tokenFile)
	}
	if err != nil {
		return err
	}

	log.Printf("Initialized 1Password client successfully")

	var processErr error
	if len(cfg.Secrets) > 0 {
		processor := s.processorFactory(client, s.outputDir)
		result, err := processor.Process(cfg)
		if result == nil {
			return fmt.Errorf("account %q: %w", cfg.Account, err)
		}
		processErr = err
		log.Printf("Successfully processed %d secrets to %s", result.ProcessedCount, s.outputDir)
		processErr = stderrors.Join(processErr, notifyServices(cfg, result.SecretPaths, s.systemdFactory))
	}
	if cfg.DesktopPublish != nil {
		processErr = stderrors.Join(processErr, publishDesktopSecrets(client, cfg.DesktopPublish))
	}
	return processErr
}

func notifyServices(cfg *config.Config, paths map[string]string, factory func(config.SystemdIntegration) (systemdManager, error)) error {
	if cfg.SystemdIntegration.Enable {
		log.Printf("Processing system service integration for %d services", len(cfg.SystemdIntegration.Services))

		systemdManager, err := factory(cfg.SystemdIntegration)
		if err != nil {
			return errors.WrapWithSuggestions(
				err,
				"Initializing system service integration",
				"system service integration",
				[]string{
					"Ensure the platform service manager is available in PATH",
					"Check the configured system service definitions",
					"Verify service manager permissions",
				},
			)
		}

		if err := systemdManager.ProcessSecretChanges(cfg.Secrets, paths); err != nil {
			return errors.WrapWithSuggestions(
				err,
				"Processing system service changes",
				"system service integration",
				[]string{
					"Check if specified services exist and are accessible",
					"Verify service manager permissions",
					"Review account service declarations",
					"Check the platform service logs",
				},
			)
		}

		log.Printf("Successfully processed system service integration")
	}

	return nil
}

// validatePrerequisites performs pre-flight checks before processing
func (s *secretCommand) validatePrerequisites(cfg *config.Config) error {
	// Check if config file exists
	if _, err := os.Stat(s.configFile); os.IsNotExist(err) {
		return errors.FileOperationError(
			"Checking configuration file",
			s.configFile,
			"Configuration file does not exist",
			err,
		)
	}

	// Check if output directory is writable
	if err := s.checkOutputDirectory(); err != nil {
		return err
	}

	// Validate token file (but don't fail if missing - let graceful handling work)
	if cfg.Auth != nil {
		return nil
	}
	validator := validation.NewValidator()
	if err := validator.ValidateTokenFile(s.tokenFile); err != nil {
		// For token errors, log a warning but don't fail
		fmt.Fprintf(os.Stderr, "WARNING: %v\n", err)
		fmt.Fprintf(os.Stderr, "INFO: Continuing with existing secrets if available\n")
	}

	return nil
}

// checkOutputDirectory ensures the output directory is accessible
func (s *secretCommand) checkOutputDirectory() error {
	// Try to create the directory if it doesn't exist
	if err := os.MkdirAll(s.outputDir, 0755); err != nil {
		return errors.FileOperationError(
			"Creating output directory",
			s.outputDir,
			"Cannot create or access output directory",
			err,
		)
	}

	// Test write permissions by creating a temporary file
	testFile, err := os.CreateTemp(s.outputDir, ".opnix-test-*")
	if err != nil {
		return fmt.Errorf("output directory is not writable: %w", err)
	}
	name := testFile.Name()
	_ = testFile.Close()
	_ = os.Remove(name)

	return nil
}
