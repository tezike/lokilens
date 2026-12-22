package awsread

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/olusolaa/lokilens/internal/lokimcp/loki"
)

const (
	VPNLogGroup      = "/vpn/openvpn-sessions"
	vpnDefaultLimit  = 100
	vpnMaxLimit      = 1000
	vpnMaxRange      = 90 * 24 * time.Hour
	vpnQueryDeadline = 60 * time.Second
)

type VPNLogsInput struct {
	Query     string
	StartTime string
	EndTime   string
	Limit     int
	Region    string
}

type VPNLogsOutput struct {
	LogGroup   string              `json:"log_group"`
	Region     string              `json:"region"`
	Query      string              `json:"query"`
	Start      string              `json:"start"`
	End        string              `json:"end"`
	Status     string              `json:"status"`
	Rows       []map[string]string `json:"rows"`
	Statistics any                 `json:"statistics,omitempty"`
}

type queryResults struct {
	Status     string `json:"status"`
	Statistics any    `json:"statistics"`
	Results    [][]struct {
		Field string `json:"field"`
		Value string `json:"value"`
	} `json:"results"`
}

func (h *ToolHandlers) VPNLogs(ctx context.Context, in VPNLogsInput) (VPNLogsOutput, error) {
	start := time.Now()
	out := VPNLogsOutput{LogGroup: VPNLogGroup}

	query := strings.TrimSpace(in.Query)
	if query == "" {
		return out, h.fail("query_vpn_logs", start, invalid("query is required, e.g. fields @timestamp, username, real_ip, auth, error | filter username = \"frank\""))
	}
	out.Query = query

	region := strings.TrimSpace(in.Region)
	if region == "" {
		region = h.region
	}
	if !regionPattern.MatchString(region) {
		return out, h.fail("query_vpn_logs", start, invalid("region %q is not a valid AWS region, e.g. eu-west-1", region))
	}
	out.Region = region

	st, err := loki.ParseTimeOrDefault(in.StartTime, 24*time.Hour)
	if err != nil {
		return out, h.fail("query_vpn_logs", start, invalid("start_time: %v", err))
	}
	et, err := loki.ParseTimeOrDefault(in.EndTime, 0)
	if err != nil {
		return out, h.fail("query_vpn_logs", start, invalid("end_time: %v", err))
	}
	if !et.After(st) {
		return out, h.fail("query_vpn_logs", start, invalid("end_time must be after start_time"))
	}
	if et.Sub(st) > vpnMaxRange {
		return out, h.fail("query_vpn_logs", start, invalid("time range exceeds %s", vpnMaxRange))
	}
	out.Start, out.End = st.UTC().Format(time.RFC3339), et.UTC().Format(time.RFC3339)

	limit := in.Limit
	if limit <= 0 {
		limit = vpnDefaultLimit
	}
	if limit > vpnMaxLimit {
		limit = vpnMaxLimit
	}

	stdout, stderr, err := h.runner.Run(ctx, h.cliPath, []string{
		"logs", "start-query",
		"--log-group-name", VPNLogGroup,
		"--start-time", strconv.FormatInt(st.Unix(), 10),
		"--end-time", strconv.FormatInt(et.Unix(), 10),
		"--query-string", query,
		"--limit", strconv.Itoa(limit),
		"--output", "json", "--no-cli-pager", "--region", region,
	})
	if err != nil {
		return out, h.fail("query_vpn_logs", start, NewAWSError("logs start-query failed", stderr, err))
	}
	var started struct {
		QueryID string `json:"queryId"`
	}
	if err := json.Unmarshal(stdout, &started); err != nil || started.QueryID == "" {
		return out, h.fail("query_vpn_logs", start, fmt.Errorf("start-query returned no queryId"))
	}

	deadline := time.Now().Add(vpnQueryDeadline)
	for {
		stdout, stderr, err := h.runner.Run(ctx, h.cliPath, []string{
			"logs", "get-query-results", "--query-id", started.QueryID,
			"--output", "json", "--no-cli-pager", "--region", region,
		})
		if err != nil {
			return out, h.fail("query_vpn_logs", start, NewAWSError("logs get-query-results failed", stderr, err))
		}
		var res queryResults
		if err := json.Unmarshal(stdout, &res); err != nil {
			return out, h.fail("query_vpn_logs", start, fmt.Errorf("aws cli returned invalid JSON: %w", err))
		}
		out.Status = res.Status
		switch res.Status {
		case "Complete", "Failed", "Cancelled", "Timeout":
			out.Statistics = res.Statistics
			out.Rows = make([]map[string]string, 0, len(res.Results))
			for _, r := range res.Results {
				row := map[string]string{}
				for _, f := range r {
					if f.Field != "@ptr" {
						row[f.Field] = f.Value
					}
				}
				out.Rows = append(out.Rows, row)
			}
			if res.Status != "Complete" {
				return out, h.fail("query_vpn_logs", start, fmt.Errorf("query ended with status %s", res.Status))
			}
			h.audit.ToolInvoked("query_vpn_logs", time.Since(start).Milliseconds(),
				slog.String("region", region), slog.Int("rows", len(out.Rows)))
			return out, nil
		}
		if time.Now().After(deadline) {
			h.runner.Run(ctx, h.cliPath, []string{"logs", "stop-query", "--query-id", started.QueryID, "--region", region})
			return out, h.fail("query_vpn_logs", start, fmt.Errorf("query did not finish within %s; narrow the time range", vpnQueryDeadline))
		}
		select {
		case <-ctx.Done():
			return out, h.fail("query_vpn_logs", start, ctx.Err())
		case <-time.After(h.pollInterval):
		}
	}
}
