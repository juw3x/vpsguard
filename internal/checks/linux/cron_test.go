package linux

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/juw3x/vpsguard/internal/audit"
)

type fakeFileInfo struct {
	name string
	mode os.FileMode
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 10 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

type statMockSys struct {
	globs map[string][]string
	stats map[string]os.FileInfo
}

func (m statMockSys) ReadFile(string) ([]byte, error)          { return nil, os.ErrNotExist }
func (m statMockSys) Glob(p string) ([]string, error)          { return m.globs[p], nil }
func (m statMockSys) RunCommand(string, ...string) (string, error) { return "", errors.New("not mocked") }
func (m statMockSys) LookPath(string) (string, error)          { return "", errors.New("not mocked") }
func (m statMockSys) EffectiveUID() int                        { return 0 }
func (m statMockSys) Stat(p string) (os.FileInfo, error) {
	if fi, ok := m.stats[p]; ok {
		return fi, nil
	}
	return nil, os.ErrNotExist
}

func TestCronChecker_DetectsWorldWritable(t *testing.T) {
	sys := statMockSys{
		globs: map[string][]string{
			"/etc/cron.d/*": {"/etc/cron.d/backup"},
		},
		stats: map[string]os.FileInfo{
			"/etc/crontab":      fakeFileInfo{name: "crontab", mode: 0o644},
			"/etc/cron.d/backup": fakeFileInfo{name: "backup", mode: 0o666},
		},
	}

	findings := CronChecker{}.Run(sys)
	if len(findings) != 1 || findings[0].ID != "USR-005" || findings[0].Status != audit.StatusFail {
		t.Fatalf("expected USR-005 FAIL, got %+v", findings)
	}
}
