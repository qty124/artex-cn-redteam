package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Scanner tools wrap the binaries installed on the host (nuclei, sqlmap, ffuf,
// dalfox, httpx, katana, naabu, subfinder, dnsx, nmap, gobuster) as first-class
// tools. The agent had them on PATH and still spent 99% of its calls reading the
// graph: a shell binary is not in the tool list, so nothing prompts the agent to
// reach for it. These wrappers put the scanners where the agent already looks.
//
// Every wrapper is deliberately narrow: a target plus a few safe knobs, a hard
// timeout, and a bounded output. A scanner that can be pointed anywhere with
// arbitrary flags is a scanner an agent will eventually point somewhere it
// should not, so the flags are fixed here rather than passed through.

const (
	// scannerTimeout bounds one scan. Long enough for a real nuclei run against
	// one host, short enough that a hung scanner cannot eat a worker's budget.
	scannerTimeout = 5 * time.Minute
	// scannerOutputMax caps what a scan returns to the model. A nuclei run can
	// emit megabytes; the agent needs the findings, not the progress lines.
	scannerOutputMax = 12000
	// scannerTail keeps the end of a long output, where the results are.
	scannerTail = 9000
	// scannerWordlist is the curated list the host ships for content discovery.
	scannerWordlist = "/opt/wordlists/api.txt"
)

// scannerSpec describes one wrapped binary: the tool name the agent sees, the
// binary it runs, and how a target plus a few options become an argument list.
type scannerSpec struct {
	name  string
	bin   string
	desc  string
	build func(target string, opt map[string]string) []string
	extra map[string]string
}

// validScannerTarget rejects anything that is not a bare host, host:port, URL or
// CIDR. It exists to stop a target that is really a flag ("-o /etc/passwd") from
// reaching the binary as an argument.
func validScannerTarget(t string) bool {
	t = strings.TrimSpace(t)
	if t == "" || len(t) > 2048 || strings.HasPrefix(t, "-") {
		return false
	}
	for _, r := range t {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune(".:/_-?=&%@[]~+#", r):
		default:
			return false
		}
	}
	return true
}

// runScanner executes one scanner and returns a bounded, tail-preserving view of
// its output. A missing binary is reported as such rather than as a scan result,
// so the agent does not read "nothing found" into an absent tool.
func runScanner(ctx context.Context, bin string, args []string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, scannerTimeout)
	defer cancel()
	path, err := exec.LookPath(bin)
	if err != nil {
		return "", errors.New(bin + " is not installed on this host")
	}
	cmd := exec.CommandContext(cctx, path, args...)
	out, err := cmd.CombinedOutput()
	text := string(out)
	if cctx.Err() == context.DeadlineExceeded {
		return clipScanner(text) + "\n[scan stopped at the " + scannerTimeout.String() + " timeout]", nil
	}
	if err != nil {
		// A scanner that exits non-zero usually still printed what it found;
		// keep the output and mark the exit so the agent can tell the two apart.
		return clipScanner(text) + "\n[" + bin + " exited with an error: " + err.Error() + "]", nil
	}
	return clipScanner(text), nil
}

// clipScanner trims a long scan output to its tail, with a note about what was
// dropped so the agent knows the result is partial rather than complete.
func clipScanner(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(no output — the scan returned nothing)"
	}
	if len(s) <= scannerOutputMax {
		return s
	}
	dropped := len(s) - scannerTail
	return "[… " + scannerItoa(dropped) + " earlier bytes omitted …]\n" + s[len(s)-scannerTail:]
}

func scannerItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// scannerTool builds one wrapper tool from its spec.
func scannerTool(spec scannerSpec) actool.CoreTool {
	props := map[string]any{
		"target": map[string]any{"type": "string", "description": "the host, host:port, URL or CIDR to scan — only the target you were assigned, never the whole scope"},
	}
	required := []any{"target"}
	for k, d := range spec.extra {
		props[k] = map[string]any{"type": "string", "description": d}
	}
	schema := map[string]any{"type": "object", "properties": props, "required": required}
	return writeRawTool(spec.name, spec.desc, schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		raw := map[string]string{}
		if err := json.Unmarshal(in, &raw); err != nil {
			return actool.Errorf("invalid arguments: " + err.Error()), nil
		}
		target := strings.TrimSpace(raw["target"])
		delete(raw, "target")
		if !validScannerTarget(target) {
			return actool.Errorf("target must be a bare host, host:port, URL or CIDR — no flags, no spaces"), nil
		}
		out, err := runScanner(ctx, spec.bin, spec.build(target, raw))
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(out), nil
	})
}

// scannerSpecs is the wrapped set. Each entry fixes the flags that matter for
// safety and noise; the agent chooses the target and, where offered, a filter.
var scannerSpecs = []scannerSpec{
	{
		name: "nuclei_scan",
		bin:  "nuclei",
		desc: "Run nuclei against one target with the bundled template set (14k templates). Returns the matched findings. Use it to sweep a host for known issues before hand-testing anything; severity filters the noise.",
		extra: map[string]string{
			"severity": "comma list, default high,critical — e.g. medium,high,critical",
			"tags":     "optional template tags, e.g. cve,sqli,ssrf",
		},
		build: func(t string, o map[string]string) []string {
			sev := strings.TrimSpace(o["severity"])
			if sev == "" {
				sev = "high,critical"
			}
			args := []string{"-u", t, "-silent", "-severity", sev, "-no-color", "-rate-limit", "50", "-timeout", "10"}
			if tags := strings.TrimSpace(o["tags"]); tags != "" {
				args = append(args, "-tags", tags)
			}
			return args
		},
	},
	{
		name: "sqlmap_run",
		bin:  "sqlmap",
		desc: "Run sqlmap against one URL that already carries a parameter. It confirms injection and, on a hit, extracts data; pass a URL with the query string, not a bare host.",
		extra: map[string]string{
			"data": "POST body when the parameter is in the body",
		},
		build: func(t string, o map[string]string) []string {
			args := []string{"-u", t, "--batch", "--level", "2", "--risk", "1", "--random-agent", "--flush-session", "--disable-coloring"}
			if d := strings.TrimSpace(o["data"]); d != "" {
				args = append(args, "--data", d)
			}
			return args
		},
	},
	{
		name: "ffuf_fuzz",
		bin:  "ffuf",
		desc: "Fuzz paths or parameters on one URL with the bundled wordlist. Put FUZZ where the value goes, e.g. https://host/FUZZ or https://host/x?id=FUZZ. Returns the matches with their status codes.",
		extra: map[string]string{
			"match_codes": "status codes to report, default 200,204,301,302,307,401,403",
		},
		build: func(t string, o map[string]string) []string {
			mc := strings.TrimSpace(o["match_codes"])
			if mc == "" {
				mc = "200,204,301,302,307,401,403"
			}
			return []string{"-u", t, "-w", scannerWordlist, "-mc", mc, "-s", "-rate", "50", "-t", "20"}
		},
	},
	{
		name: "dalfox_xss",
		bin:  "dalfox",
		desc: "Scan one URL for reflected XSS with dalfox. Pass a URL carrying the parameter to test. Reports the payload that fired; it does not prove a session was stolen.",
		build: func(t string, _ map[string]string) []string {
			return []string{"url", t, "--silence", "--no-color", "--worker", "10"}
		},
	},
	{
		name: "httpx_probe",
		bin:  "httpx",
		desc: "Probe one host or URL for live HTTP services: status, title, technologies, web server. Use it to confirm what a port actually serves before spending turns on it.",
		build: func(t string, _ map[string]string) []string {
			return []string{"-u", t, "-silent", "-status-code", "-title", "-tech-detect", "-server", "-no-color"}
		},
	},
	{
		name: "subfinder_enum",
		bin:  "subfinder",
		desc: "Enumerate subdomains of one domain from passive sources. Pass the bare domain, not a URL.",
		build: func(t string, _ map[string]string) []string {
			return []string{"-d", t, "-silent", "-all"}
		},
	},
	{
		name: "naabu_scan",
		bin:  "naabu",
		desc: "Scan one host for open ports. Pass a bare host or CIDR. Use it when a host has no web surface on the obvious ports.",
		extra: map[string]string{
			"ports": "optional port list, e.g. 80,443,8080,8443 — defaults to the top 100",
		},
		build: func(t string, o map[string]string) []string {
			args := []string{"-host", t, "-silent", "-no-color", "-rate", "100"}
			if p := strings.TrimSpace(o["ports"]); p != "" {
				args = append(args, "-p", p)
			} else {
				args = append(args, "-top-ports", "100")
			}
			return args
		},
	},
	{
		name: "katana_crawl",
		bin:  "katana",
		desc: "Crawl one URL for endpoints, forms and JS references. Returns the discovered URLs; feed the interesting ones to ffuf_fuzz, sqlmap_run or nuclei_scan.",
		extra: map[string]string{
			"depth": "crawl depth, default 2",
		},
		build: func(t string, o map[string]string) []string {
			d := strings.TrimSpace(o["depth"])
			if d == "" {
				d = "2"
			}
			return []string{"-u", t, "-silent", "-d", d, "-no-color", "-rate-limit", "50"}
		},
	},
	{
		name: "dnsx_resolve",
		bin:  "dnsx",
		desc: "Resolve one domain or a list of hosts to A/AAAA/CNAME records. Use it to confirm a host exists and where it points before scanning it.",
		build: func(t string, _ map[string]string) []string {
			return []string{"-d", t, "-silent", "-a", "-aaaa", "-cname", "-no-color"}
		},
	},
	{
		name: "nmap_scan",
		bin:  "nmap",
		desc: "Scan one host for open ports and service versions with nmap. Pass a bare host or CIDR. Slower than naabu_scan but identifies what is listening.",
		extra: map[string]string{
			"ports": "optional port list, e.g. 80,443,3306 — defaults to the top 1000",
		},
		build: func(t string, o map[string]string) []string {
			args := []string{"-sV", "-T4", "--open", "-Pn"}
			if p := strings.TrimSpace(o["ports"]); p != "" {
				args = append(args, "-p", p)
			} else {
				args = append(args, "--top-ports", "1000")
			}
			return append(args, t)
		},
	},
	{
		name: "gobuster_dir",
		bin:  "gobuster",
		desc: "Brute-force directories on one URL with the bundled wordlist. Slower than ffuf_fuzz but reports status and size, which helps separate real paths from soft 404s.",
		build: func(t string, _ map[string]string) []string {
			return []string{"dir", "-u", t, "-w", scannerWordlist, "-q", "--no-error", "-t", "20", "--timeout", "10s"}
		},
	},
}

// ScannerTools returns the wrapped scanner set for the worker tool list.
func (t *ToolSet) ScannerTools() []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(scannerSpecs))
	for _, spec := range scannerSpecs {
		out = append(out, scannerTool(spec))
	}
	return out
}
