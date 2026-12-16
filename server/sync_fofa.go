package server

// FOFA asset sync (ported from ARTEX-God's server/sync_fofa.go to the 0.7.x
// Server API).
//
// FOFA is a cyberspace search engine. FOFA is a direct REST API: the operator
// stores an email + API key, searches with FOFA syntax, previews the rows, then
// merges them into the asset graph. Credentials live in the settings table
// (fofa.email / fofa.key); the key is never returned in plain text — the status
// endpoint only reports whether one is set, and a masked value keeps the
// stored key on save.
//
// These calls go through the configured global proxy, NOT the MITM recording
// proxy: fofa.info is not a target under test.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

const (
	fofaAPIBase       = "https://fofa.info"
	fofaFields        = "host,ip,port,protocol,domain,title,server,icp"
	fofaMaxResults    = 5000
	fofaPreviewMax    = 100
	fofaDefaultPage   = 100
	settingFofaEmail  = "fofa.email"
	settingFofaKey    = "fofa.key"
	fofaClientTimeout = 25 * time.Second
)

type fofaRow struct {
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
	Domain   string `json:"domain"`
	Title    string `json:"title"`
	Server   string `json:"server"`
}

type fofaSearchResp struct {
	Error   bool       `json:"error"`
	Errmsg  string     `json:"errmsg"`
	Mode    string     `json:"mode"`
	Size    int        `json:"size"`
	Results [][]string `json:"results"`
}

func (s *Server) fofaCreds() (email, key string) {
	if s.m == nil || s.m.pg == nil {
		return "", ""
	}
	email, _, _ = s.m.pg.GetSetting(settingFofaEmail)
	key, _, _ = s.m.pg.GetSetting(settingFofaKey)
	return strings.TrimSpace(email), strings.TrimSpace(key)
}

func (s *Server) fofaClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		Proxy: func(*http.Request) (*url.URL, error) {
			if s.m == nil {
				return nil, nil
			}
			p := s.m.GlobalProxy()
			if strings.TrimSpace(p) == "" {
				return nil, nil
			}
			return url.Parse(p)
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func (s *Server) fofaGet(ctx context.Context, email, key, path string, extra url.Values, out any) error {
	q := url.Values{}
	if email != "" {
		q.Set("email", email)
	}
	q.Set("key", key)
	for k, vs := range extra {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u := fofaAPIBase + path + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := s.fofaClient(fofaClientTimeout).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("FOFA 认证失败（HTTP %d），请检查 email / key", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("FOFA 返回 HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (s *Server) fofaSearch(ctx context.Context, email, key, query string, size, page int) (fofaSearchResp, error) {
	var out fofaSearchResp
	extra := url.Values{}
	extra.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(query)))
	extra.Set("fields", fofaFields)
	extra.Set("size", strconv.Itoa(size))
	extra.Set("page", strconv.Itoa(page))
	if err := s.fofaGet(ctx, email, key, "/api/v1/search/all", extra, &out); err != nil {
		return out, err
	}
	if out.Error {
		msg := out.Errmsg
		if msg == "" {
			msg = "FOFA 查询失败"
		}
		return out, fmt.Errorf("%s", msg)
	}
	return out, nil
}

func (s *Server) fofaProbe(ctx context.Context, email, key string) error {
	var out struct {
		Error  bool   `json:"error"`
		Errmsg string `json:"errmsg"`
	}
	if err := s.fofaGet(ctx, email, key, "/api/v1/info/my", url.Values{}, &out); err != nil {
		return err
	}
	if out.Error {
		if out.Errmsg == "" {
			out.Errmsg = "账号校验失败"
		}
		return fmt.Errorf("%s", out.Errmsg)
	}
	return nil
}

func rowToFofaRow(row []string) fofaRow {
	at := func(i int) string {
		if i < len(row) {
			return row[i]
		}
		return ""
	}
	return fofaRow{
		Host: at(0), IP: at(1), Port: at(2), Protocol: at(3),
		Domain: at(4), Title: at(5), Server: at(6),
	}
}

// GET /api/sync/fofa/status
func (s *Server) syncFofaStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	email, key := s.fofaCreds()
	configured := key != ""
	reachable := false
	if configured {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		reachable = s.fofaProbe(ctx, email, key) == nil
	}
	writeJSON(w, 200, map[string]any{
		"configured": configured,
		"reachable":  reachable,
		"email":      email,
	})
}

// POST /api/sync/fofa/datasource
func (s *Server) syncFofaDatasource(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var body struct {
		Email string `json:"email"`
		Key   string `json:"key"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	curEmail, curKey := s.fofaCreds()
	newEmail := curEmail
	if e := strings.TrimSpace(body.Email); e != "" {
		newEmail = e
	}
	newKey := curKey
	if k := strings.TrimSpace(body.Key); k != "" && !notify.IsMasked(k) {
		newKey = k
	}
	if newEmail != curEmail {
		if err := s.m.pg.SetSetting(settingFofaEmail, newEmail); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if newKey != curKey {
		if err := s.m.pg.SetSetting(settingFofaKey, newKey); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{
		"configured": newKey != "",
		"email":      newEmail,
	})
}

// POST /api/sync/fofa/query  (preview, no writes)
func (s *Server) syncFofaQuery(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var body struct {
		Query string `json:"query"`
		Size  int    `json:"size"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	query := strings.TrimSpace(body.Query)
	if query == "" {
		writeErr(w, 400, "query 不能为空")
		return
	}
	email, key := s.fofaCreds()
	if key == "" {
		writeErr(w, 400, "未配置 FOFA key，请先保存账号")
		return
	}
	size := body.Size
	if size <= 0 || size > fofaPreviewMax {
		size = fofaPreviewMax
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	resp, err := s.fofaSearch(ctx, email, key, query, size, 1)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	rows := make([]fofaRow, 0, len(resp.Results))
	for _, row := range resp.Results {
		rows = append(rows, rowToFofaRow(row))
	}
	writeJSON(w, 200, map[string]any{
		"total": resp.Size,
		"mode":  resp.Mode,
		"rows":  rows,
	})
}

// POST /api/sync/fofa/sync  (search + import assets)
func (s *Server) syncFofaRun(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Query string `json:"query"`
		Size  int    `json:"size"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	query := strings.TrimSpace(req.Query)
	if query == "" {
		writeErr(w, 400, "query 不能为空")
		return
	}
	email, key := s.fofaCreds()
	if key == "" {
		writeErr(w, 400, "未配置 FOFA key，请先保存账号")
		return
	}
	target := req.Size
	if target <= 0 || target > fofaMaxResults {
		target = fofaMaxResults
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	synced := map[string]int{"service": 0, "ip": 0, "subdomain": 0, "domain": 0}
	var warnings, errs []string
	imported := 0
	fofaTotal := 0
	truncated := false

	for page := 1; imported < target; page++ {
		resp, err := s.fofaSearch(ctx, email, key, query, fofaDefaultPage, page)
		if err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 页拉取失败: %v", page, err))
			break
		}
		if page == 1 {
			fofaTotal = resp.Size
		}
		if len(resp.Results) == 0 {
			break
		}
		for _, row := range resp.Results {
			if imported >= target {
				truncated = true
				break
			}
			if e := fofaIngest(as, row, synced); e != "" {
				errs = append(errs, e)
			}
			imported++
		}
		if len(resp.Results) < fofaDefaultPage {
			break
		}
		if imported >= target {
			truncated = fofaTotal > imported
			break
		}
	}

	writeJSON(w, 200, map[string]any{
		"synced":    synced,
		"total":     fofaTotal,
		"imported":  imported,
		"truncated": truncated,
		"warnings":  warnings,
		"errors":    errs,
	})
}

func fofaIngest(as *db.AssetStore, row []string, synced map[string]int) string {
	at := func(i int) string {
		if i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	host := at(0)
	ip := at(1)
	portStr := at(2)
	protocol := strings.ToLower(at(3))
	domain := at(4)
	title := at(5)

	scheme, hostname, hostPort := splitFofaHost(host)
	if portStr == "" {
		portStr = hostPort
	}
	errStr := ""

	if net.ParseIP(ip) != nil {
		bound := domain
		if bound == "" {
			bound = hostname
		}
		boundList := []string(nil)
		if bound != "" {
			boundList = []string{bound}
		}
		if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: boundList}); err == nil {
			synced["ip"]++
		} else {
			errStr = "IP " + ip + " 入库失败: " + err.Error()
		}
	}

	if domain != "" {
		if _, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); err == nil {
			synced["domain"]++
		}
		if hostname != "" && hostname != domain && net.ParseIP(hostname) == nil {
			if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: hostname}); err == nil {
				synced["subdomain"]++
			}
		}
	}

	isHTTP := protocol == "http" || protocol == "https" || scheme == "http" || scheme == "https"
	if isHTTP {
		u := buildFofaURL(scheme, protocol, hostname, hostPort)
		if u != "" {
			if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, PageTitle: title, IP: ip}); err == nil {
				synced["service"]++
			} else {
				errStr = "HTTP 服务 " + u + " 入库失败: " + err.Error()
			}
		}
	} else if protocol != "" && portStr != "" {
		if port, perr := strconv.Atoi(portStr); perr == nil && port > 0 && port <= 65535 {
			d := domain
			if d == "" && net.ParseIP(hostname) == nil {
				d = hostname
			}
			if _, err := as.UpsertOtherService(db.UpsertOtherServiceReq{Domain: d, IP: ip, Port: port, ServiceName: protocol}); err == nil {
				synced["service"]++
			}
		}
	}
	return errStr
}

func splitFofaHost(host string) (scheme, hostname, port string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", "", ""
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			return strings.ToLower(u.Scheme), u.Hostname(), u.Port()
		}
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		return "", h, p
	}
	return "", host, ""
}

func buildFofaURL(scheme, protocol, hostname, port string) string {
	if hostname == "" {
		return ""
	}
	sc := scheme
	if sc == "" {
		sc = protocol
	}
	if sc != "http" && sc != "https" {
		if port == "443" {
			sc = "https"
		} else {
			sc = "http"
		}
	}
	hostpart := hostname
	if port != "" {
		defaultPort := (sc == "http" && port == "80") || (sc == "https" && port == "443")
		if !defaultPort {
			hostpart = net.JoinHostPort(hostname, port)
		}
	}
	return sc + "://" + hostpart
}
