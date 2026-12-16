package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// srcSeverityCN maps an ARTEX severity to the Chinese SRC grade.
func srcSeverityCN(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return "信息/未评级"
	}
}

// srcAssetURLs returns the distinct URLs from the finding's traffic bindings.
func srcAssetURLs(f *db.DBFinding) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, b := range f.TrafficBindings {
		u := strings.TrimSpace(b.Snapshot.URL)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

// SRCReport renders the findings in the Chinese SRC-submission format. It is
// output-only: the finding model and the inference prompts are untouched.
//
// One section per finding: title, grade, type, affected URL, description,
// reproduction (the finding's own detailed report when present), evidence,
// bound raw request/response snapshots, impact and remediation placeholders.
func SRCReport(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# SRC 漏洞提交报告\n\n")
	fmt.Fprintf(&b, "- **生成时间**：%s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **漏洞数量**：%d\n\n", len(items))
	if len(items) == 0 {
		b.WriteString("_没有可导出的漏洞。_\n")
		return b.String()
	}

	b.WriteString("> 提交前请逐条确认：受影响的范围内资产、可复现步骤、原始请求、危害等级与证据一致；")
	b.WriteString("重复漏洞已去重；所有请求/响应中的凭据已按平台要求脱敏。\n\n")

	for i, f := range items {
		fmt.Fprintf(&b, "---\n\n## %d. %s\n\n", i+1, findingTitle(f))
		fmt.Fprintf(&b, "- **危害等级**：%s\n", srcSeverityCN(f.Severity))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **漏洞类型**：%s\n", f.VulnClass)
		}
		if urls := srcAssetURLs(f); len(urls) > 0 {
			b.WriteString("- **受影响地址**：\n")
			for _, u := range urls {
				fmt.Fprintf(&b, "  - %s\n", u)
			}
		}
		if f.TaskDescription != "" {
			fmt.Fprintf(&b, "- **测试任务**：%s\n", oneLine(f.TaskDescription))
		}
		fmt.Fprintf(&b, "- **发现时间**：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if f.VerificationStatus != "" {
			fmt.Fprintf(&b, "- **验证状态**：%s\n", f.VerificationStatus)
		}
		if f.ConfidenceRationale != "" {
			fmt.Fprintf(&b, "- **结论依据**：%s\n", oneLine(f.ConfidenceRationale))
		}
		if f.Counterevidence != "" {
			fmt.Fprintf(&b, "- **已排除的干扰**：%s\n", oneLine(f.Counterevidence))
		}

		b.WriteString("\n### 漏洞描述\n\n")
		if s := strings.TrimSpace(f.Summary); s != "" {
			b.WriteString(s + "\n\n")
		} else {
			b.WriteString("（无）\n\n")
		}

		if r := strings.TrimSpace(f.Report); r != "" {
			b.WriteString("### 详细报告 / 复现步骤\n\n")
			b.WriteString(r + "\n\n")
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			b.WriteString("### 证据\n\n")
			b.WriteString(fencedBlock(e))
			b.WriteString("\n")
		}

		b.WriteString("### 原始请求与响应\n\n")
		if len(f.TrafficBindings) == 0 {
			b.WriteString("（该漏洞没有绑定流量证据）\n\n")
		} else {
			for j, tb := range f.TrafficBindings {
				sn := tb.Snapshot
				fmt.Fprintf(&b, "#### 证据 %d：`%s %s`（状态码 %d）\n\n", j+1, sn.Method,
					strings.ReplaceAll(sn.URL, "`", "%60"), sn.Status)
				if tb.Note != "" {
					fmt.Fprintf(&b, "%s\n\n", tb.Note)
				}
				if strings.TrimSpace(sn.ReqHead) != "" {
					b.WriteString("**请求**\n\n")
					b.WriteString(fencedBlock(strings.TrimRight(sn.ReqHead, "\n")))
					b.WriteString("\n")
				} else {
					b.WriteString("请求报文未包含在导出快照中（可用 md-zip 导出获取 request.http）。\n\n")
				}
				if strings.TrimSpace(sn.RespHead) != "" {
					b.WriteString("**响应**\n\n")
					b.WriteString(fencedBlock(strings.TrimRight(sn.RespHead, "\n")))
					b.WriteString("\n")
				} else {
					b.WriteString("响应报文未包含在导出快照中（可用 md-zip 导出获取 response.http）。\n\n")
				}
			}
		}

		b.WriteString("### 影响与修复建议\n\n")
		b.WriteString("- **影响**：（提交前按实际业务补充数据/权限影响）\n")
		b.WriteString("- **修复建议**：（提交前按实际根因补充修复方案）\n\n")
	}
	return b.String()
}
