package awsread

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/olusolaa/lokilens/internal/lokimcp/audit"
)

type scriptedRunner struct {
	replies [][]byte
	args    [][]string
}

func (s *scriptedRunner) Run(ctx context.Context, name string, args []string) ([]byte, []byte, error) {
	s.args = append(s.args, args)
	if len(s.replies) == 0 {
		return nil, []byte("no reply"), errors.New("exit 1")
	}
	r := s.replies[0]
	s.replies = s.replies[1:]
	return r, nil, nil
}

func newVPNHandlers(r Runner) *ToolHandlers {
	h := NewToolHandlers(r, "aws", "eu-west-1", audit.New(slog.New(slog.NewTextHandler(io.Discard, nil))))
	h.pollInterval = time.Millisecond
	return h
}

func TestVPNLogs_PollsUntilCompleteAndPinsLogGroup(t *testing.T) {
	sr := &scriptedRunner{replies: [][]byte{
		[]byte(`{"queryId":"q1"}`),
		[]byte(`{"status":"Running","results":[]}`),
		[]byte(`{"status":"Complete","statistics":{"recordsMatched":1},"results":[[{"field":"username","value":"frank"},{"field":"real_ip","value":"203.0.113.7"},{"field":"@ptr","value":"x"}]]}`),
	}}
	out, err := newVPNHandlers(sr).VPNLogs(context.Background(), VPNLogsInput{
		Query: `fields username, real_ip | filter auth = 0`, StartTime: "2h ago", Limit: 5000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != "Complete" || len(out.Rows) != 1 || out.Rows[0]["username"] != "frank" || out.Rows[0]["real_ip"] != "203.0.113.7" {
		t.Fatalf("out = %+v", out)
	}
	if _, ok := out.Rows[0]["@ptr"]; ok {
		t.Fatal("@ptr should be dropped")
	}
	if len(sr.args) != 3 {
		t.Fatalf("calls = %d, want 3", len(sr.args))
	}
	first := strings.Join(sr.args[0], " ")
	for _, want := range []string{"logs start-query", "--log-group-name " + VPNLogGroup, "--limit 1000", "--region eu-west-1"} {
		if !strings.Contains(first, want) {
			t.Fatalf("start-query argv %q missing %q", first, want)
		}
	}
	if sr.args[1][1] != "get-query-results" || sr.args[1][3] != "q1" {
		t.Fatalf("poll argv = %v", sr.args[1])
	}
}

func TestVPNLogs_Validation(t *testing.T) {
	cases := []VPNLogsInput{
		{Query: ""},
		{Query: "fields @timestamp", StartTime: "1h ago", EndTime: "2h ago"},
		{Query: "fields @timestamp", StartTime: "3000h ago"},
		{Query: "fields @timestamp", Region: "nowhere"},
	}
	for _, in := range cases {
		sr := &scriptedRunner{}
		if _, err := newVPNHandlers(sr).VPNLogs(context.Background(), in); err == nil {
			t.Fatalf("input %+v: expected error", in)
		}
		if len(sr.args) != 0 {
			t.Fatalf("input %+v: aws called %d times", in, len(sr.args))
		}
	}
}

func TestVPNLogs_FailedQueryReturnsError(t *testing.T) {
	sr := &scriptedRunner{replies: [][]byte{
		[]byte(`{"queryId":"q1"}`),
		[]byte(`{"status":"Failed","results":[]}`),
	}}
	if _, err := newVPNHandlers(sr).VPNLogs(context.Background(), VPNLogsInput{Query: "fields @timestamp"}); err == nil {
		t.Fatal("expected error for Failed status")
	}
}
