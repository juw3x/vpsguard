package linux

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/juw3x/vpsguard/internal/audit"
)

type cmdMockSys struct {
	bins map[string]string
	cmds map[string]string
}

func (m cmdMockSys) ReadFile(string) ([]byte, error)   { return nil, os.ErrNotExist }
func (m cmdMockSys) Glob(string) ([]string, error)     { return nil, nil }
func (m cmdMockSys) Stat(string) (os.FileInfo, error)  { return nil, os.ErrNotExist }
func (m cmdMockSys) EffectiveUID() int                 { return 0 }
func (m cmdMockSys) LookPath(file string) (string, error) {
	if p, ok := m.bins[file]; ok {
		return p, nil
	}
	return "", errors.New("not found")
}
func (m cmdMockSys) RunCommand(name string, args ...string) (string, error) {
	key := name + " " + strings.Join(args, " ")
	if out, ok := m.cmds[key]; ok {
		return out, nil
	}
	return "", errors.New("command failed")
}

func TestFirewallChecker_UFWActiveDefaultAllow(t *testing.T) {
	sys := cmdMockSys{
		bins: map[string]string{"ufw": "/usr/sbin/ufw"},
		cmds: map[string]string{
			"ufw status verbose": "Status: active\nLogging: on (low)\nDefault: allow (incoming), allow (outgoing)\n",
		},
	}

	findings := FirewallChecker{}.Run(sys)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Status != audit.StatusPass {
		t.Errorf("expected FW-001 PASS, got %s", findings[0].Status)
	}
	if findings[1].ID != "FW-002" || findings[1].Status != audit.StatusFail {
		t.Errorf("expected FW-002 FAIL, got %+v", findings[1])
	}
}

func TestPortsChecker_DetectsExposedPostgresAndRedis(t *testing.T) {
	ssOut := `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*          users:(("sshd",pid=100,fd=3))
tcp   LISTEN 0      128    0.0.0.0:5432       0.0.0.0:*          users:(("postgres",pid=200,fd=4))
tcp   LISTEN 0      128    127.0.0.1:6379     0.0.0.0:*          users:(("redis",pid=300,fd=5))
tcp   LISTEN 0      128    [::]:2375          [::]:*             users:(("dockerd",pid=400,fd=6))
`
	sys := cmdMockSys{
		cmds: map[string]string{"ss -tulnp": ssOut},
	}

	findings := PortsChecker{}.Run(sys)
	if len(findings) == 0 || findings[0].ID != "NET-001" || findings[0].Status != audit.StatusFail {
		t.Fatalf("expected NET-001 FAIL, got %+v", findings)
	}
	if !strings.Contains(findings[0].Evidence, "5432") || !strings.Contains(findings[0].Evidence, "2375") {
		t.Errorf("expected 5432 and 2375 in evidence, got %s", findings[0].Evidence)
	}
	if strings.Contains(findings[0].Evidence, "6379") {
		t.Errorf("did not expect localhost-bound 6379 in evidence, got %s", findings[0].Evidence)
	}
}
