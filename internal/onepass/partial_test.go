package onepass

import (
	"context"
	"github.com/1password/onepassword-sdk-go"
	"testing"
)

func TestResolveSecretsReturnsPartialSuccessForAccountContinuation(t *testing.T) {
	const good = "op://Example/Good/field"
	const bad = "op://Example/Missing/field"
	client := &Client{secrets: fakeSecretsAPI{resolveAll: func(context.Context, []string) (onepassword.ResolveAllResponse, error) {
		content := onepassword.ResolvedReference{Secret: "valid-content"}
		return onepassword.ResolveAllResponse{IndividualResponses: map[string]onepassword.Response[onepassword.ResolvedReference, onepassword.ResolveReferenceError]{
			good: {Content: &content},
		}}, nil
	}}}
	values, err := client.ResolveSecrets([]string{good, bad})
	if err == nil || values[good] != "valid-content" {
		t.Fatalf("lost successful entries during partial failure: %v %v", values, err)
	}
	if _, ok := values[bad]; ok {
		t.Fatal("missing reference was returned as an empty secret")
	}
}
