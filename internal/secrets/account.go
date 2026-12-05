package secrets

import (
	stderrors "errors"
	"fmt"
	"github.com/ermengchao/opnix/internal/config"
	"github.com/ermengchao/opnix/internal/errors"
)

// processAccount batches unique references without mixing credential sources.
// Provider partial successes can be published while every failed entry is reported.
func (p *Processor) processAccount(cfg *config.Config) (*ProcessResult, error) {
	result := &ProcessResult{SecretPaths: map[string]string{}}
	fieldReferences, fileReferences := uniqueReferencesByKind(cfg.Secrets)
	var fields map[string]string
	var files map[string][]byte
	var fieldErr, fileErr error
	if len(fieldReferences) > 0 {
		fields, fieldErr = p.client.ResolveSecrets(fieldReferences)
	}
	if fieldErr != nil && !cfg.ErrorHandling.ContinueOnError {
		return result, fmt.Errorf("account %q: %w", cfg.Account, fieldErr)
	}
	if len(fileReferences) > 0 {
		files, fileErr = p.client.ResolveFiles(fileReferences)
	}
	if fileErr != nil && !cfg.ErrorHandling.ContinueOnError {
		return result, fmt.Errorf("account %q: %w", cfg.Account, fileErr)
	}
	var failures []error
	for i, secret := range cfg.Secrets {
		var value []byte
		var ok bool
		err := fieldErr
		if secret.Kind == config.SecretKindFile {
			value, ok = files[secret.Reference]
			err = fileErr
		} else {
			var text string
			text, ok = fields[secret.Reference]
			value = []byte(text)
		}
		context := secret.Name
		if context == "" {
			context = secret.Path
		}
		var path string
		if ok {
			path, err = p.processSecret(secret, context, value)
		} else {
			err = referenceFailure(err, secret.Reference)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("account %q entry %q: %w", cfg.Account, context, err))
			if !cfg.ErrorHandling.ContinueOnError {
				break
			}
			continue
		}
		result.SecretPaths[fmt.Sprintf("secret[%d]:%s", i, secret.Path)] = path
		result.ProcessedCount++
	}
	return result, stderrors.Join(failures...)
}

func referenceFailure(err error, reference string) error {
	var resolution *errors.ProviderResolutionError
	if stderrors.As(err, &resolution) {
		for _, failure := range resolution.Failures {
			if failure.Reference == reference {
				return failure
			}
		}
	}
	if err != nil {
		return err
	}
	return &errors.ProviderError{Kind: errors.ProviderErrorMissingReference, Reference: reference, Issue: "provider returned no value"}
}
