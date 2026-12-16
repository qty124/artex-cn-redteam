package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSRCReportRendersChineseFieldsAndTraffic(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{{
		ID:        7,
		Name:      "SQL 注入导致任意读取",
		VulnClass: "SQLi",
		Severity:  "high",
		Summary:   "参数 id 未参数化。",
		Evidence:  "union select 回显",
		Status:    "confirmed",
		Report:    "1. 访问 /api/user?id=1\n2. 观察回显",
		AssetIDs:  []int64{1},
		CreatedAt: now,
		TrafficBindings: []db.FindingTrafficBinding{{
			ID:   3,
			Role: "exploit",
			Note: "注入点",
			Snapshot: db.TrafficEvidenceSnapshot{
				Method:   "GET",
				URL:      "https://target.example/api/user?id=1",
				Status:   200,
				ReqHead:  "GET /api/user?id=1 HTTP/1.1\r\nHost: target.example\r\n\r\n",
				RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
			},
		}},
	}}
	out := SRCReport(fs, now)
	for _, want := range []string{"SRC 漏洞提交报告", "危害等级", "高危", "受影响地址", "https://target.example/api/user?id=1", "原始请求与响应", "GET /api/user?id=1 HTTP/1.1", "SQL 注入导致任意读取"} {
		if !strings.Contains(out, want) {
			t.Fatalf("SRCReport missing %q:\n%s", want, out)
		}
	}
}
