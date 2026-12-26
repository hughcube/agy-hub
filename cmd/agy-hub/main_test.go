package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hughcube/agy-hub/internal/cli"
	"github.com/hughcube/agy-hub/internal/config"
)

func TestHandleMainErrorCodesAndRedaction(t *testing.T) {
	const sampleVal = "redaction_fixture_991122"

	cases := []struct {
		name     string
		err      error
		wantCode int
		wantSub  string
	}{
		{
			name:     "nil",
			err:      nil,
			wantCode: 0,
		},
		{
			name:     "exit_code_error_redacted",
			err:      &cli.ExitCodeError{Code: 7, Message: "failed https://host/cb?token=" + sampleVal},
			wantCode: 7,
			wantSub:  "[REDACTED]",
		},
		{
			name:     "validation_error_redacted",
			err:      &config.ValidationError{Err: errors.New("bad #t=" + sampleVal)},
			wantCode: 2,
			wantSub:  "[REDACTED]",
		},
		{
			name:     "context_canceled",
			err:      context.Canceled,
			wantCode: 130,
			wantSub:  "Interrupted.",
		},
		{
			name:     "generic_error_redacted",
			err:      errors.New("Authorization: Bearer " + sampleVal),
			wantCode: 1,
			wantSub:  "[REDACTED]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			got := handleMainError(tc.err, &buf)
			if got != tc.wantCode {
				t.Fatalf("handleMainError code = %d, want %d (stderr=%q)", got, tc.wantCode, buf.String())
			}
			if strings.Contains(buf.String(), sampleVal) {
				t.Fatalf("stderr leaked value: %q", buf.String())
			}
			if tc.wantSub != "" && !strings.Contains(buf.String(), tc.wantSub) {
				t.Fatalf("stderr = %q, want substring %q", buf.String(), tc.wantSub)
			}
		})
	}
}
