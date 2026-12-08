package docker

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/juw3x/vpsguard/internal/audit"
)

type mockDockerSys struct {
	psOut      string
	inspectOut string
}

func (m mockDockerSys) ReadFile(string) ([]byte, error)     { return nil, os.ErrNotExist }
func (m mockDockerSys) Glob(string) ([]string, error)       { return nil, nil }
func (m mockDockerSys) Stat(string) (os.FileInfo, error)    { return nil, os.ErrNotExist }
func (m mockDockerSys) LookPath(file string) (string, error) {
	if file == "docker" {
		return "/usr/bin/docker", nil
	}
	return "", errors.New("not found")
}
func (m mockDockerSys) EffectiveUID() int { return 0 }
func (m mockDockerSys) RunCommand(name string, args ...string) (string, error) {
	if name == "docker" && len(args) > 0 && args[0] == "ps" {
		return m.psOut, nil
	}
	if name == "docker" && len(args) > 0 && args[0] == "inspect" {
		return m.inspectOut, nil
	}
	return "", errors.New("unexpected command")
}

func TestContainersChecker_DetectsCommonVPSIssues(t *testing.T) {
	inspectJSON := `[
		{
			"Name": "/leaky-app",
			"Config": {
				"User": "",
				"Env": ["APP_ENV=prod", "DB_PASSWORD=supersecretvalue123", "JWT_SECRET=abc"]
			},
			"HostConfig": {
				"Privileged": true,
				"NetworkMode": "host",
				"Memory": 0,
				"PortBindings": {
					"5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5432"}]
				}
			},
			"Mounts": [
				{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}
			]
		}
	]`

	findings := ContainersChecker{}.Run(mockDockerSys{
		psOut:      "abc123\n",
		inspectOut: inspectJSON,
	})

	byID := map[string]audit.Finding{}
	for _, f := range findings {
		byID[f.ID] = f
	}

	if byID["DOC-002"].Status != audit.StatusFail {
		t.Errorf("expected DOC-002 FAIL (0.0.0.0 port), got %s", byID["DOC-002"].Status)
	}
	if byID["DOC-003"].Status != audit.StatusFail {
		t.Errorf("expected DOC-003 FAIL (privileged), got %s", byID["DOC-003"].Status)
	}
	if byID["DOC-004"].Status != audit.StatusFail {
		t.Errorf("expected DOC-004 FAIL (docker.sock), got %s", byID["DOC-004"].Status)
	}
	if byID["DOC-006"].Status != audit.StatusWarn {
		t.Errorf("expected DOC-006 WARN (secrets in env), got %s", byID["DOC-006"].Status)
	}
	// Ensure secret values are NEVER leaked in Evidence!
	if strings.Contains(byID["DOC-006"].Evidence, "supersecretvalue123") {
		t.Fatalf("secret value leaked in evidence: %s", byID["DOC-006"].Evidence)
	}
}
