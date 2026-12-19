package brain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/gateway"
)

// TrinoQuerier runs queries through Trino's client REST protocol.
// Trino must use ostrog as its OPA access control, so the same policies apply.
type TrinoQuerier struct {
	URL    string // for example http://trino:8080
	Source string
	HTTP   *http.Client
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

// Query implements Querier.
func (t TrinoQuerier) Query(ctx context.Context, user, agent, sql string, maxRows int) (Result, error) {
	client := t.HTTP
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	src := t.Source
	if src == "" {
		src = "ostrog-mcp"
	}
	do := func(method, uri string, body io.Reader) (trinoPage, error) {
		var page trinoPage
		req, err := http.NewRequestWithContext(ctx, method, uri, body)
		if err != nil {
			return page, err
		}
		req.Header.Set("X-Trino-User", user)
		req.Header.Set("X-Trino-Source", src)
		if agent != "" {
			req.Header.Set("X-Trino-Extra-Credential", gateway.AgentCredentialKey+"="+agent)
		}
		resp, err := client.Do(req)
		if err != nil {
			return page, err
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			return page, fmt.Errorf("trino: %s: %s", resp.Status, strings.TrimSpace(string(b)))
		}
		return page, json.NewDecoder(resp.Body).Decode(&page)
	}
	page, err := do(http.MethodPost, strings.TrimRight(t.URL, "/")+"/v1/statement", strings.NewReader(sql))
	var res Result
	for err == nil {
		if page.Error != nil {
			return res, fmt.Errorf("trino: %s", page.Error.Message)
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
		if page.NextURI == "" || res.Truncated {
			if res.Truncated && page.NextURI != "" {
				req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, page.NextURI, nil)
				if resp, e := client.Do(req); e == nil {
					resp.Body.Close()
				}
			}
			return res, nil
		}
		page, err = do(http.MethodGet, page.NextURI, nil)
	}
	return res, err
}
