package audit

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Sys abstracts OS interactions so every check can be unit-tested cleanly.
type Sys interface {
	ReadFile(path string) ([]byte, error)
	Glob(pattern string) ([]string, error)
	Stat(path string) (os.FileInfo, error)
	RunCommand(name string, args ...string) (string, error)
	LookPath(file string) (string, error)
	EffectiveUID() int
}

// RealSys executes checks against the local host OS.
type RealSys struct {
	CommandTimeout time.Duration
}

// NewRealSys returns a RealSys with a sensible default command timeout.
func NewRealSys() *RealSys {
	return &RealSys{CommandTimeout: 8 * time.Second}
}

func (r *RealSys) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (r *RealSys) Glob(pattern string) ([]string, error) {
	return filepath.Glob(pattern)
}

func (r *RealSys) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

func (r *RealSys) RunCommand(name string, args ...string) (string, error) {
	timeout := r.CommandTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

func (r *RealSys) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (r *RealSys) EffectiveUID() int {
	return os.Geteuid()
}
