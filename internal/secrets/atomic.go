package secrets

import (
	"fmt"
	"github.com/ermengchao/opnix/internal/config"
	"os"
	"path/filepath"
	"strings"
)

func (p *Processor) writeAtomic(path string, value []byte, mode os.FileMode, owner, group, name string) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s: refusing to replace a non-regular secret file", name)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".opnix-secret-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	defer func() { _ = file.Close() }()
	if _, err := file.Write(value); err != nil {
		return err
	}
	if err := p.setOwnership(temporary, owner, group, name); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

// canonicalDestination follows existing parent directories (including macOS /var),
// but never follows the final file/symlink which is the object being replaced.
func canonicalDestination(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent := filepath.Dir(absolute)
	tail := filepath.Base(absolute)
	for {
		resolved, err := filepath.EvalSymlinks(parent)
		if err == nil {
			return filepath.Join(resolved, tail), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		next := filepath.Dir(parent)
		if next == parent {
			return "", err
		}
		tail = filepath.Join(filepath.Base(parent), tail)
		parent = next
	}
}

func (p *Processor) validateDestinations(secrets []config.Secret) error {
	seen := map[string]string{}
	for i, secret := range secrets {
		name := fmt.Sprintf("secret[%d]:%s", i, secret.Path)
		path, err := p.resolveSecretPathWithTemplate(secret, name)
		if err != nil {
			return err
		}
		for _, destination := range append([]string{path}, secret.Symlinks...) {
			canonical, err := canonicalDestination(destination)
			if err != nil {
				return err
			}
			for previous, context := range seen {
				if canonical == previous || strings.HasPrefix(canonical, previous+string(os.PathSeparator)) || strings.HasPrefix(previous, canonical+string(os.PathSeparator)) {
					return fmt.Errorf("path collision: %s (%s) conflicts with %s (%s)", name, canonical, context, previous)
				}
			}
			seen[canonical] = name
		}
	}
	return nil
}

// validateAccountPaths compares the complete module declaration on the target
// filesystem. This catches cross-account aliases such as /var/run vs /run or a
// custom symlinked parent without inspecting the target machine at Nix evaluation.
func validateAccountPaths(destinations, protected []string) error {
	var resolved []string
	for _, path := range destinations {
		canonical, err := canonicalDestination(path)
		if err != nil {
			return err
		}
		for _, previous := range resolved {
			if pathOverlap(canonical, previous) {
				return fmt.Errorf("account output path collision: %s and %s", canonical, previous)
			}
		}
		resolved = append(resolved, canonical)
	}
	for _, path := range protected {
		canonical, err := canonicalDestination(path)
		if err != nil {
			return err
		}
		for _, destination := range resolved {
			if pathOverlap(canonical, destination) {
				return fmt.Errorf("secret output %s conflicts with protected path %s", destination, canonical)
			}
		}
	}
	return nil
}

func pathOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) || strings.HasPrefix(b, a+string(os.PathSeparator))
}
