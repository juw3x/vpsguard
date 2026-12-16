package audit

import "testing"

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"/etc/ssh/sshd_config": `'/etc/ssh/sshd_config'`,
		"a'b":                  `'a'\''b'`,
		"$(whoami)":            `'$(whoami)'`,
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
