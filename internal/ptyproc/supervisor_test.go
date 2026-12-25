package ptyproc

import (
	"strings"
	"testing"
)

func TestProcessPTYBufferSlidingTailAndANSI(t *testing.T) {
	var lines []string
	// Token split across two chunks without newline until chunk 2
	chunk1 := "\x1b[32mOpen in your browser: http://localhost:4400/#t=abcDEF123"
	chunk2 := "456789xyz\x1b[0m\r\nServer version: 1.9.4\r\n"

	tail := ProcessPTYBuffer(chunk1, func(l string) { lines = append(lines, l) })
	if len(lines) != 0 {
		t.Fatalf("expected no premature line flush, got %v", lines)
	}
	tail = ProcessPTYBuffer(tail+chunk2, func(l string) { lines = append(lines, l) })
	if tail != "" {
		t.Fatalf("expected empty tail after CRLF, got %q", tail)
	}
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %v", lines)
	}
	if !strings.Contains(lines[0], "#t=abcDEF123456789xyz") {
		t.Fatalf("split token not reassembled cleanly: %q", lines[0])
	}
	if lines[1] != "Server version: 1.9.4" {
		t.Fatalf("version line mismatch: %q", lines[1])
	}
}

func TestSplitCompleteUTF8AcrossChunkBoundaries(t *testing.T) {
	// 3-byte Chinese "你好" (6 bytes) + 4-byte emoji "🚀" (4 bytes) split at EVERY possible byte boundary
	full := []byte("hello你好🚀world")
	for split := 1; split < len(full); split++ {
		c1, rem := splitCompleteUTF8(full[:split])
		c2, rem2 := splitCompleteUTF8(append(rem, full[split:]...))
		got := string(c1) + string(c2) + string(rem2)
		if got != string(full) {
			t.Fatalf("UTF-8 corrupted at split=%d: got %q, want %q", split, got, string(full))
		}
	}
}
