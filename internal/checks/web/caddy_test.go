package web

import (
	"testing"

	"github.com/juw3x/vpsguard/internal/audit"
)

func TestCaddyChecker_DetectsHTTPAndMissingHeaders(t *testing.T) {
	sys := mockWebSys{
		files: map[string][]byte{
			"/etc/caddy/Caddyfile": []byte(`
{
    auto_https off
}

http://example.com {
    reverse_proxy 127.0.0.1:8080
}
`),
		},
	}

	findings := CaddyChecker{}.Run(sys)
	byID := map[string]audit.Finding{}
	for _, f := range findings {
		byID[f.ID] = f
	}
	if byID["WEB-004"].Status != audit.StatusFail {
		t.Errorf("expected WEB-004 FAIL, got %s", byID["WEB-004"].Status)
	}
	if byID["WEB-005"].Status != audit.StatusWarn {
		t.Errorf("expected WEB-005 WARN, got %s", byID["WEB-005"].Status)
	}
}

func TestCaddyChecker_HardenedPasses(t *testing.T) {
	sys := mockWebSys{
		files: map[string][]byte{
			"/etc/caddy/Caddyfile": []byte(`
app.example.com {
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options "nosniff"
    }
    reverse_proxy 127.0.0.1:3000
}
`),
		},
	}

	findings := CaddyChecker{}.Run(sys)
	for _, f := range findings {
		if f.Status != audit.StatusPass {
			t.Errorf("expected PASS for %s, got %s", f.ID, f.Status)
		}
	}
}
