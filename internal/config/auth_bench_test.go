package config

import (
	"testing"

	"github.com/sanyaden/ostrog/internal/testenv"
)

// BenchmarkProviderToken measures one request's worth of sign-in: validating a provider
// token (RS256, 2048-bit key) and resolving its principal.
func BenchmarkProviderToken(b *testing.B) {
	p := testenv.NewOIDCProvider(b)
	cfg, err := Load(testenv.Examples(b, "../..", "  token_ttl: 1h\n", "  token_ttl: 1h\n"+p.YAML("")))
	if err != nil {
		b.Fatal(err)
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		b.Fatal(err)
	}
	defer rt.Close()
	tok := p.Token(b, map[string]any{"sub": "u", "preferred_username": "bob", "azp": "ostrog-web"})
	b.ResetTimer()
	for b.Loop() {
		if _, err := rt.Authenticate(tok); err != nil {
			b.Fatal(err)
		}
	}
}
