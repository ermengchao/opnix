package systemd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ermengchao/opnix/internal/config"
	"github.com/ermengchao/opnix/internal/errors"
)

// ServiceAction defines how to handle a service when secrets change
type ServiceAction struct {
	Name    string
	Start   bool
	Restart bool
	Signal  string
	After   []string
}

type serviceStatus struct {
	ActiveState string
	SubState    string
	Result      string
}

// SecretHash represents a stored hash of a secret's content
type SecretHash struct {
	Path         string    `json:"path"`
	Hash         string    `json:"hash"`
	LastModified time.Time `json:"lastModified"`
}

// HashStore manages secret content hashes for change detection
type HashStore struct {
	Hashes   map[string]SecretHash `json:"hashes"`
	filePath string
}

// Manager handles systemd service integration and change detection
type Manager struct {
	config    config.SystemdIntegration
	hashStore *HashStore
	dryRun    bool
	systemctl string
	platform  string
}

// NewManager creates a new systemd integration manager
func NewManager(cfg config.SystemdIntegration) (*Manager, error) {
	// Find systemctl binary
	binary := "systemctl"
	if cfg.Platform == "launchd" {
		binary = "launchctl"
	}
	if cfg.Platform != "" && cfg.Platform != "systemd" && cfg.Platform != "launchd" {
		return nil, fmt.Errorf("unsupported service platform %q", cfg.Platform)
	}
	systemctl, err := exec.LookPath(binary)
	if err != nil {
		return nil, errors.FileOperationError(
			"Finding systemctl binary",
			"systemctl",
			"systemctl not found in PATH - systemd integration requires systemd",
			err,
		)
	}

	// Initialize hash store if change detection is enabled
	var hashStore *HashStore
	if cfg.ChangeDetection.Enable {
		hashStore, err = NewHashStore(cfg.ChangeDetection.HashFile)
		if err != nil {
			return nil, err
		}
	}

	return &Manager{
		config:    cfg,
		hashStore: hashStore,
		systemctl: systemctl,
		platform:  cfg.Platform,
	}, nil
}

// NewHashStore creates or loads a hash store from disk
func NewHashStore(filePath string) (*HashStore, error) {
	store := &HashStore{
		Hashes:   make(map[string]SecretHash),
		filePath: filePath,
	}

	// Create parent directory if it doesn't exist
	if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
		return nil, errors.FileOperationError(
			"Creating hash store directory",
			filepath.Dir(filePath),
			"Failed to create directory for hash store",
			err,
		)
	}

	// Load existing hashes if file exists
	if _, err := os.Stat(filePath); err == nil {
		if err := store.load(); err != nil {
			return nil, err
		}
	}

	return store, nil
}

// load reads the hash store from disk
func (hs *HashStore) load() error {
	data, err := os.ReadFile(hs.filePath)
	if err != nil {
		return errors.FileOperationError(
			"Loading hash store",
			hs.filePath,
			"Failed to read hash store file",
			err,
		)
	}

	if err := json.Unmarshal(data, hs); err != nil {
		return errors.ConfigError(
			"Parsing hash store",
			"Invalid JSON format in hash store file",
			err,
		)
	}

	return nil
}

// save writes the hash store to disk
func (hs *HashStore) save() error {
	data, err := json.MarshalIndent(hs, "", "  ")
	if err != nil {
		return errors.ConfigError(
			"Serializing hash store",
			"Failed to marshal hash store data",
			err,
		)
	}

	file, err := os.CreateTemp(filepath.Dir(hs.filePath), ".opnix-hashes-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	defer func() { _ = file.Close() }()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, hs.filePath); err != nil {
		return err
	}

	return nil
}

// calculateHash calculates SHA-256 hash of a file's content
func (hs *HashStore) calculateHash(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", errors.FileOperationError(
			"Opening file for hashing",
			filePath,
			"Failed to open file for hash calculation",
			err,
		)
	}
	defer func() { _ = file.Close() }() // Ignore error - defer cleanup is best effort

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", errors.FileOperationError(
			"Reading file for hashing",
			filePath,
			"Failed to read file content for hash calculation",
			err,
		)
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// HasChanged checks if a secret has changed since last deployment
func (hs *HashStore) hasChanged(filePath string) (bool, error) {
	// Calculate current hash
	currentHash, err := hs.calculateHash(filePath)
	if err != nil {
		return false, err
	}

	// Get file info for modification time
	fileInfo, err := os.Stat(filePath)
	if err != nil {
		return false, errors.FileOperationError(
			"Getting file info",
			filePath,
			"Failed to get file information",
			err,
		)
	}

	// Check if we have a previous hash
	previousHash, exists := hs.Hashes[filePath]
	if !exists {
		// First time seeing this file - it's "changed"
		hs.Hashes[filePath] = SecretHash{
			Path:         filePath,
			Hash:         currentHash,
			LastModified: fileInfo.ModTime(),
		}
		return true, nil
	}

	// Compare hashes
	if previousHash.Hash != currentHash {
		// Content changed - update stored hash
		hs.Hashes[filePath] = SecretHash{
			Path:         filePath,
			Hash:         currentHash,
			LastModified: fileInfo.ModTime(),
		}
		return true, nil
	}

	// No change detected
	return false, nil
}

// ExtractServiceActions extracts service actions from secret configuration
func (m *Manager) ExtractServiceActions(secret config.Secret, secretName string) ([]ServiceAction, error) {
	if secret.Services == nil {
		return nil, nil
	}

	var actions []ServiceAction

	switch services := secret.Services.(type) {
	case []string:
		for _, name := range services {
			actions = append(actions, ServiceAction{Name: m.serviceName(name), Restart: m.config.RestartOnChange})
		}
	case []interface{}:
		// Simple list of service names
		for _, svc := range services {
			if serviceName, ok := svc.(string); ok {
				actions = append(actions, ServiceAction{
					Name:    m.serviceName(serviceName),
					Restart: m.config.RestartOnChange,
					After:   []string{"opnix-secrets.service"},
				})
			}
		}

	case map[string]interface{}:
		// Advanced service configuration
		for serviceName, svcConfig := range services {
			action := ServiceAction{
				Name:    m.serviceName(serviceName),
				Restart: m.config.RestartOnChange,
				After:   []string{"opnix-secrets.service"},
			}

			// Parse service configuration
			if configMap, ok := svcConfig.(map[string]interface{}); ok {
				if restart, ok := configMap["restart"].(bool); ok {
					action.Restart = restart
				}
				if signal, ok := configMap["signal"].(string); ok {
					action.Signal = signal
				}
				if after, ok := configMap["after"].([]interface{}); ok {
					var afterServices []string
					for _, a := range after {
						if afterService, ok := a.(string); ok {
							afterServices = append(afterServices, afterService)
						}
					}
					action.After = afterServices
				}
			}

			actions = append(actions, action)
		}

	default:
		return nil, errors.ConfigError(
			fmt.Sprintf("Parsing services for secret %s", secretName),
			"Services field must be an array of strings or object with service configurations",
			nil,
		)
	}

	return actions, nil
}

// ProcessSecretChanges processes secrets and determines which services need restart
func (m *Manager) ProcessSecretChanges(secrets []config.Secret, secretPaths map[string]string) (resultErr error) {
	if !m.config.Enable {
		return nil
	}
	var oldHashes map[string]SecretHash
	if m.hashStore != nil {
		oldHashes = map[string]SecretHash{}
		for path, hash := range m.hashStore.Hashes {
			oldHashes[path] = hash
		}
		defer func() {
			if resultErr != nil {
				m.hashStore.Hashes = oldHashes
			}
		}()
	}
	var configured, changed []ServiceAction
	var failures []error
	for i, secret := range secrets {
		name := fmt.Sprintf("secret[%d]:%s", i, secret.Path)
		path, ok := secretPaths[name]
		// The processor reports only successfully published entries. Never hash or
		// notify an entry which failed while other entries continued.
		if !ok {
			continue
		}
		actions, err := m.ExtractServiceActions(secret, name)
		if err == nil {
			configured = append(configured, actions...)
			different := true
			if m.config.ChangeDetection.Enable && m.hashStore != nil {
				different, err = m.hashStore.hasChanged(path)
			}
			if err == nil && different {
				changed = append(changed, actions...)
			}
		}
		if err != nil {
			failures = append(failures, err)
			if !m.config.ErrorHandling.ContinueOnError {
				return stderrors.Join(failures...)
			}
		}
	}
	recovery, err := m.collectRecoveryActions(configured, changed)
	if err != nil {
		failures = append(failures, err)
	}
	if err := m.processServiceActions(append(changed, recovery...)); err != nil {
		failures = append(failures, err)
	}
	if len(failures) > 0 {
		return stderrors.Join(failures...)
	}
	// Commit hashes only after successful notification, so a failed restart is
	// retried on the next invocation even when the remote value stays identical.
	if m.hashStore != nil {
		return m.hashStore.save()
	}
	return nil
}

func (m *Manager) collectRecoveryActions(configuredActions, _ []ServiceAction) ([]ServiceAction, error) {
	var recoveryActions []ServiceAction
	seen := map[string]bool{}
	for _, action := range configuredActions {
		if seen[action.Name] {
			continue
		}
		seen[action.Name] = true
		recoverService, err := m.shouldRecoverService(action.Name)
		if err != nil {
			if m.config.ErrorHandling.ContinueOnError {
				fmt.Fprintf(os.Stderr, "WARNING: Cannot check recovery status for %s: %v\n", action.Name, err)
				continue
			}
			return nil, err
		}
		if !recoverService {
			continue
		}

		recoveryAction := action
		recoveryAction.Start = true
		recoveryAction.Restart = false
		recoveryAction.Signal = ""
		recoveryActions = append(recoveryActions, recoveryAction)
	}

	if len(recoveryActions) > 0 {
		var serviceNames []string
		for _, action := range recoveryActions {
			serviceNames = append(serviceNames, action.Name)
		}
		fmt.Printf("INFO: Recovering %d services after successful secret processing: %v\n", len(recoveryActions), serviceNames)
	}

	return recoveryActions, nil
}

// processServiceActions executes the required service actions
func (m *Manager) processServiceActions(actions []ServiceAction) error {
	// Group actions by service to avoid duplicate operations
	serviceActions := make(map[string]ServiceAction)
	for _, action := range actions {
		// Start wins over restart/reload because try-restart is a no-op for inactive units.
		if existing, exists := serviceActions[action.Name]; exists {
			if existing.Start {
				continue
			}

			if action.Start {
				serviceActions[action.Name] = action
			} else if action.Restart && !existing.Restart {
				serviceActions[action.Name] = action
			}
		} else {
			serviceActions[action.Name] = action
		}
	}

	// Execute actions with retry logic
	var failures []string
	names := make([]string, 0, len(serviceActions))
	for name := range serviceActions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, serviceName := range names {
		action := serviceActions[serviceName]
		if err := m.executeServiceAction(action); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", serviceName, err))

			if !m.config.ErrorHandling.ContinueOnError {
				return errors.ServiceError(
					fmt.Sprintf("Executing service action for %s", serviceName),
					serviceName,
					"start/restart/reload",
					err,
				)
			}
		}
	}

	if len(failures) > 0 {
		return fmt.Errorf("system service operations failed: %s", strings.Join(failures, "; "))
	}

	return nil
}

// executeServiceAction executes a single service action with retry logic
func (m *Manager) executeServiceAction(action ServiceAction) error {
	cmd := m.systemctl
	var args []string
	if m.platform == "launchd" {
		if !action.Restart && !action.Start && action.Signal == "" {
			return fmt.Errorf("launchd service %s requires an explicit signal for reload", action.Name)
		}
		target := "system/" + action.Name
		if action.Signal != "" {
			args = []string{"kill", action.Signal, target}
		} else {
			args = []string{"kickstart", "-k", target}
		}
	} else if action.Start {
		args = []string{"--no-block", "start", action.Name}
	} else if action.Signal != "" {
		args = []string{"--no-block", "kill", "--signal=" + action.Signal, action.Name}
	} else if action.Restart {
		args = []string{"--no-block", "try-restart", action.Name}
	} else {
		args = []string{"--no-block", "reload", action.Name}
	}

	// Execute with retry logic
	var lastErr error
	for attempt := 0; attempt <= m.config.ErrorHandling.MaxRetries; attempt++ {
		if attempt > 0 {
			fmt.Printf("INFO: Retrying service action for %s (attempt %d/%d)\n",
				action.Name, attempt+1, m.config.ErrorHandling.MaxRetries)
			time.Sleep(time.Duration(attempt) * time.Second)
		}

		if m.dryRun {
			fmt.Printf("DRY-RUN: Would execute: %s %s\n", cmd, strings.Join(args, " "))
			return nil
		}

		execCmd := exec.Command(cmd, args...)
		err := execCmd.Run()
		if err != nil {
			lastErr = fmt.Errorf("service operation for %s failed: %w", action.Name, err)
			continue
		}

		// Success
		fmt.Printf("INFO: Successfully executed service action for %s\n", action.Name)
		return nil
	}

	return lastErr
}

// SetDryRun enables dry-run mode for testing
func (m *Manager) SetDryRun(dryRun bool) {
	m.dryRun = dryRun
}

// IsServiceRunning checks if a systemd service is currently running
func (m *Manager) IsServiceRunning(serviceName string) (bool, error) {
	status, err := m.getServiceStatus(serviceName)
	if err != nil {
		return false, err
	}

	return status.ActiveState == "active", nil
}

func (m *Manager) shouldRecoverService(serviceName string) (bool, error) {
	status, err := m.getServiceStatus(serviceName)
	if err != nil {
		return false, err
	}

	if status.ActiveState == "active" {
		return false, nil
	}

	if status.ActiveState == "failed" {
		return true, nil
	}

	return status.ActiveState == "inactive" && status.Result == "dependency", nil
}

func (m *Manager) getServiceStatus(serviceName string) (serviceStatus, error) {
	if m.platform == "launchd" {
		output, err := exec.Command(m.systemctl, "print", "system/"+serviceName).Output()
		if err != nil {
			return serviceStatus{}, fmt.Errorf("launchd service %s is unavailable: %w", serviceName, err)
		}
		if strings.Contains(string(output), "state = running") {
			return serviceStatus{ActiveState: "active"}, nil
		}
		// launchd has no systemd-style dependency failure state. Do not restart a
		// deliberately stopped or successful oneshot job merely because it is idle.
		return serviceStatus{ActiveState: "inactive"}, nil
	}
	cmd := exec.Command(m.systemctl, "show", serviceName, "--property=ActiveState", "--property=SubState", "--property=Result")
	output, err := cmd.Output()
	if err != nil {
		return serviceStatus{}, errors.ServiceError(
			"Checking service status",
			serviceName,
			"show",
			err,
		)
	}

	status := serviceStatus{}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		switch parts[0] {
		case "ActiveState":
			status.ActiveState = parts[1]
		case "SubState":
			status.SubState = parts[1]
		case "Result":
			status.Result = parts[1]
		}
	}

	if status.ActiveState == "" {
		return serviceStatus{}, errors.ServiceError(
			"Checking service status",
			serviceName,
			"show",
			fmt.Errorf("missing ActiveState in systemctl output"),
		)
	}

	return status, nil
}

// ValidateServices checks that all configured services exist and are valid
func (m *Manager) ValidateServices(services []string) error {
	for _, serviceName := range services {
		// Check if service unit exists
		args := []string{"cat", serviceName}
		if m.platform == "launchd" {
			args = []string{"print", "system/" + serviceName}
		}
		cmd := exec.Command(m.systemctl, args...)
		if err := cmd.Run(); err != nil {
			return errors.ServiceError(
				"Validating service configuration",
				serviceName,
				"cat",
				fmt.Errorf("service unit not found or not accessible"),
			)
		}
	}

	return nil
}

func (m *Manager) serviceName(name string) string {
	if m.platform == "launchd" {
		return name
	}
	return strings.TrimSuffix(name, ".service")
}
