package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/gateway"
)

// TrinoQuerier runs queries through Trino's client REST protocol.
// Trino must use ostrog as its OPA access control, so the same policies apply.
//
// With ServiceUser set, the querier authenticates to Trino as that service identity
// and asks to run the query as the user (X-Trino-User); Trino then asks ostrog whether
// the service identity may impersonate. Without it, Trino takes X-Trino-User on trust,
// which is only acceptable when nothing else can reach Trino (local development).
type TrinoQuerier struct {
	URL         string // for example https://trino:8443
	Source      string
	ServiceUser string
	Password    string
	HTTP        *http.Client
	// Timeout bounds one whole query, all pages included. Zero means two minutes.
	Timeout time.Duration
}

type trinoPage struct {
	NextURI string `json:"nextUri"`
	Columns []struct {
		Name string `json:"name"`
	} `json:"columns"`
	Data  [][]any `json:"data"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// maxPages bounds how long a query is followed.
const maxPages = 100000

// Query implements Querier.
func (t TrinoQuerier) Query(ctx context.Context, user, agent, sql string, maxRows int) (Result, error) {
	base, err := url.Parse(t.URL)
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return Result{}, errors.New("trino: invalid gateway URL")
	}
	client := t.HTTP
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	src := t.Source
	if src == "" {
		src = "ostrog-mcp"
	}
	newRequest := func(method, uri string, body io.Reader) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, uri, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-Trino-User", user)
		req.Header.Set("X-Trino-Source", src)
		if agent != "" {
			req.Header.Set("X-Trino-Extra-Credential", gateway.AgentCredentialKey+"="+url.QueryEscape(agent))
		}
		if t.ServiceUser != "" {
			req.SetBasicAuth(t.ServiceUser, t.Password)
		}
		return req, nil
	}
	do := func(method, uri string, body io.Reader) (trinoPage, error) {
		var page trinoPage
		req, err := newRequest(method, uri, body)
		if err != nil {
			return page, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return page, fmt.Errorf("trino: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode/100 != 2 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			return page, fmt.Errorf("trino: %s: %s", resp.Status, strings.TrimSpace(string(b)))
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&page); err != nil {
			return page, fmt.Errorf("trino: bad response: %w", err)
		}
		return page, nil
	}
	// next checks that Trino sends us back to itself and nowhere else.
	next := func(uri string) (string, error) {
		u, err := url.Parse(uri)
		if err != nil || u.Host != base.Host || u.Scheme != base.Scheme {
			return "", errors.New("trino: next page points to another host")
		}
		return u.String(), nil
	}
	var res Result
	page, err := do(http.MethodPost, strings.TrimRight(t.URL, "/")+"/v1/statement", strings.NewReader(sql))
	for i := 0; err == nil; i++ {
		if page.Error != nil {
			return Result{}, fmt.Errorf("trino: %s", page.Error.Message)
		}
		if res.Columns == nil && len(page.Columns) > 0 {
			for _, c := range page.Columns {
				res.Columns = append(res.Columns, c.Name)
			}
		}
		for _, row := range page.Data {
			if len(res.Rows) >= maxRows {
				res.Truncated = true
				break
			}
			res.Rows = append(res.Rows, row)
		}
		if page.NextURI == "" {
			return res, nil
		}
		uri, nerr := next(page.NextURI)
		if nerr != nil {
			return Result{}, nerr
		}
		if res.Truncated || i >= maxPages {
			// Enough rows: cancel the rest of the query.
			if req, rerr := newRequest(http.MethodDelete, uri, nil); rerr == nil {
				if resp, derr := client.Do(req); derr == nil {
					_ = resp.Body.Close()
				}
			}
			res.Truncated = true
			return res, nil
		}
		page, err = do(http.MethodGet, uri, nil)
	}
	return Result{}, err
}
