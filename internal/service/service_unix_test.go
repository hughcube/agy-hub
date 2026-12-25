//go:build !windows

package service

import (
	"strings"
	"testing"
)

func TestEscapeSystemdArg(t *testing.T) {
	for _, bad := range []string{"foo\nbar", "foo\rbar", "foo\x00bar"} {
		if _, err := escapeSystemdArg(bad); err == nil {
			t.Fatalf("expected error for control char in %q", bad)
		}
	}

	cases := []struct {
		in   string
		want string
	}{
		{"/usr/local/bin/agy-hub", "/usr/local/bin/agy-hub"},
		{"hello world", `"hello world"`},
		{`a"b`, `"a\"b"`},
		{"a'b", `"a'b"`},
		{"$HOME", `"$$HOME"`},
		{"100%ok", `"100%%ok"`},
		{"`cmd`", "\"`cmd`\""},
		{`a\b c`, `"a\\b c"`},
	}
	for _, tc := range cases {
		got, err := escapeSystemdArg(tc.in)
		if err != nil {
			t.Fatalf("escapeSystemdArg(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("escapeSystemdArg(%q): want %q, got %q", tc.in, tc.want, got)
		}
		if strings.Contains(tc.in, "%") && !strings.HasPrefix(got, `"`) {
			t.Fatalf("expected %% arg to be double-quoted: %q", got)
		}
	}
}
