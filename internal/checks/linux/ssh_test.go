package linux

import (
	"errors"
	"os"
	"testing"

	"github.com/juw3x/vpsguard/internal/audit"
)

type mockSys struct {
	files map[string]string
	globs map[string][]string
}

func (m mockSys) ReadFile(path string) ([]byte, error) {
	v, ok := m.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return []byte(v), nil
}
func (m mockSys) Glob(pattern string) ([]string, error)    { return m.globs[pattern], nil }
func (m mockSys) Stat(path string) (os.FileInfo, error)    { return nil, os.ErrNotExist }
func (m mockSys) RunCommand(string, ...string) (string, error) { return "", errors.New("not mocked") }
func (m mockSys) LookPath(string) (string, error)          { return "", errors.New("not mocked") }
func (m mockSys) EffectiveUID() int                        { return 0 }

func TestSSHChecker_HardenedConfig(t *testing.T) {
	sys := mockSys{
		files: map[string]string{
			"/etc/ssh/sshd_config": `
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
`,
		},
	}

	findings := SSHChecker{}.Run(sys)
	for _, f := range findings {
		if f.Status != audit.StatusPass {
			t.Errorf("expected PASS for %s (%s), got %s", f.ID, f.Title, f.Status)
		}
	}
}

func TestSSHChecker_InsecureDropInOverridesMain(t *testing.T) {
	sys := mockSys{
		globs: map[string][]string{
			"/etc/ssh/sshd_config.d/*.conf": {"/etc/ssh/sshd_config.d/50-cloud-init.conf"},
		},
		files: map[string]string{
			"/etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
			"/etc/ssh/sshd_config":                      "PermitRootLogin yes\nPasswordAuthentication no\n",
		},
	}

	findings := SSHChecker{}.Run(sys)
	byID := map[string]audit.Finding{}
	for _, f := range findings {
		byID[f.ID] = f
	}
	if byID["SSH-001"].Status != audit.StatusFail {
		t.Errorf("expected SSH-001 FAIL, got %s", byID["SSH-001"].Status)
	}
	if byID["SSH-002"].Status != audit.StatusFail {
		t.Errorf("expected SSH-002 FAIL due to drop-in override, got %s", byID["SSH-002"].Status)
	}
}
