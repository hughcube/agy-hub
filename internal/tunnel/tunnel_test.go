package tunnel

import (
	"testing"
)

func TestSelectBackend(t *testing.T) {
	b, err := SelectBackend("gossh")
	if err != nil || b != "gossh" {
		t.Fatalf("expected gossh backend, got %q err=%v", b, err)
	}
	bAuto, err := SelectBackend("auto")
	if err != nil || (bAuto != "openssh" && bAuto != "gossh") {
		t.Fatalf("expected auto to pick openssh or gossh, got %q err=%v", bAuto, err)
	}
	if _, err := SelectBackend("invalid"); err == nil {
		t.Fatal("expected invalid backend to fail")
	}
}
