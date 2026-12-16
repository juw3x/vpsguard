package audit

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"
)

// SSHRemoteSys implements Sys by executing read-only commands on a remote host
// over the system `ssh` binary (respecting ~/.ssh/config and ssh-agent),
// enabling agentless remote VPS audits from any OS.
type SSHRemoteSys struct {
	Target         string
	CommandTimeout time.Duration
	uidLoaded      bool
	cachedUID      int
}

// NewSSHRemoteSys creates a remote Sys targeting `user@host` (or ~/.ssh/config alias).
func NewSSHRemoteSys(target string) *SSHRemoteSys {
	return &SSHRemoteSys{
		Target:         target,
		CommandTimeout: 12 * time.Second,
	}
}

func (s *SSHRemoteSys) execRemote(remoteCmd string) (string, error) {
	timeout := s.CommandTimeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ssh",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "LogLevel=ERROR",
		s.Target,
		remoteCmd,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		combined := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
		return combined, err
	}
	return stdout.String(), nil
}

func (s *SSHRemoteSys) ReadFile(p string) ([]byte, error) {
	out, err := s.execRemote("cat -- " + shellQuote(p))
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

func (s *SSHRemoteSys) Glob(pattern string) ([]string, error) {
	// Pattern comes from hardcoded audit rules (e.g. /etc/ssh/sshd_config.d/*.conf).
	cmd := fmt.Sprintf(`sh -c 'for f in %s; do [ -e "$f" ] && printf "%%s\n" "$f"; done'`, pattern)
	out, err := s.execRemote(cmd)
	if err != nil {
		return nil, err
	}
	var matches []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			matches = append(matches, line)
		}
	}
	return matches, nil
}

func (s *SSHRemoteSys) Stat(p string) (os.FileInfo, error) {
	out, err := s.execRemote("stat -c '%a %F' -- " + shellQuote(p))
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) < 2 {
		return nil, fmt.Errorf("unexpected stat output: %q", out)
	}
	permVal, err := strconv.ParseUint(fields[0], 8, 32)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(permVal)
	if strings.Contains(strings.ToLower(strings.Join(fields[1:], " ")), "directory") {
		mode |= os.ModeDir
	}
	return remoteFileInfo{name: path.Base(p), mode: mode}, nil
}

func (s *SSHRemoteSys) RunCommand(name string, args ...string) (string, error) {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, shellQuote(name))
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	out, err := s.execRemote(strings.Join(parts, " "))
	return strings.TrimSpace(out), err
}

func (s *SSHRemoteSys) LookPath(file string) (string, error) {
	out, err := s.execRemote("command -v -- " + shellQuote(file))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func (s *SSHRemoteSys) EffectiveUID() int {
	if s.uidLoaded {
		return s.cachedUID
	}
	s.uidLoaded = true
	out, err := s.execRemote("id -u")
	if err != nil {
		s.cachedUID = -1
		return s.cachedUID
	}
	uid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		s.cachedUID = -1
		return s.cachedUID
	}
	s.cachedUID = uid
	return s.cachedUID
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type remoteFileInfo struct {
	name string
	mode os.FileMode
}

func (r remoteFileInfo) Name() string       { return r.name }
func (r remoteFileInfo) Size() int64        { return 0 }
func (r remoteFileInfo) Mode() os.FileMode  { return r.mode }
func (r remoteFileInfo) ModTime() time.Time { return time.Time{} }
func (r remoteFileInfo) IsDir() bool        { return r.mode.IsDir() }
func (r remoteFileInfo) Sys() any           { return nil }
