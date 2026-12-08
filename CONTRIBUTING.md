# Contributing to vpsguard

Contributions are welcome — especially real-world Linux, Docker, and Web/TLS security checks!

## Adding a new security check

1. Every check implements the `audit.Checker` interface in `internal/audit/runner.go`:
   - `Name() string`
   - `Module() string` (`"linux"`, `"docker"`, or `"web"`)
   - `Run(sys audit.Sys) []audit.Finding`
2. Always interact with the OS through `audit.Sys` (`ReadFile`, `Glob`, `Stat`, `RunCommand`, `LookPath`) instead of calling `os` or `exec` directly — this keeps all checks 100% unit-testable on any OS.
3. Keep all checks strictly **read-only**. Never modify system files or leak secret values in `Finding.Evidence`.
4. Register your checker in `cmd/vpsguard/main.go`.
5. Add unit tests using a mock `audit.Sys` and run:

```bash
go vet ./...
go test -v ./...
```
