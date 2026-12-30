// Package catalog reads objects from Unity Catalog OSS through its REST API.
package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Table is the subset of a Unity Catalog table that Ostrog uses.
type Table struct {
	Name        string            `json:"name"`
	CatalogName string            `json:"catalog_name"`
	SchemaName  string            `json:"schema_name"`
	TableID     string            `json:"table_id"`
	TableType   string            `json:"table_type"`
	Owner       string            `json:"owner"`
	Comment     string            `json:"comment"`
	Properties  map[string]string `json:"properties"`
	Columns     []Column          `json:"columns"`
}

// Object types, as Ostrog names them.
const (
	TypeTable    = "table"
	TypeView     = "view"
	TypeVolume   = "volume"
	TypeFunction = "function"
	TypeModel    = "model"
)

// Type tells a view, of any kind, from a table.
func (t Table) Type() string {
	if strings.Contains(strings.ToUpper(t.TableType), "VIEW") {
		return TypeView
	}
	return TypeTable
}

// Asset is an object of Unity Catalog that is not a table: a volume, a function or a
// registered model. A function's parameters are its columns.
type Asset struct {
	Name    string
	Comment string
	Columns []Column
}

// Column is one column of a table.
type Column struct {
	Name     string `json:"name"`
	TypeName string `json:"type_name"`
	TypeText string `json:"type_text"`
	Comment  string `json:"comment"`
}

// Type returns the most readable type the catalog gave for the column.
func (c Column) Type() string {
	if c.TypeText != "" {
		return c.TypeText
	}
	return strings.ToLower(c.TypeName)
}

// FullName returns catalog.schema.table.
func (t Table) FullName() string { return t.CatalogName + "." + t.SchemaName + "." + t.Name }

// Client talks to a Unity Catalog server. The zero value is not usable; use New.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// APIPrefix is the Unity Catalog REST API path.
const APIPrefix = "/api/2.1/unity-catalog"

// New returns a client for the server at baseURL (for example http://unitycatalog:8080).
func New(baseURL, token string) *Client {
	return &Client{base: strings.TrimRight(baseURL, "/") + APIPrefix, token: token, http: &http.Client{
		Timeout: 30 * time.Second,
		// The catalog token must never follow a redirect to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// ErrNotFound is returned for a missing object.
var ErrNotFound = errors.New("not found")

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("unity catalog %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

// ListCatalogs returns catalog names.
func (c *Client) ListCatalogs(ctx context.Context) ([]string, error) {
	var names []string
	err := c.paginate(ctx, "/catalogs", url.Values{}, func(raw json.RawMessage) error {
		var page struct {
			Catalogs []struct {
				Name string `json:"name"`
			} `json:"catalogs"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, x := range page.Catalogs {
			names = append(names, x.Name)
		}
		return nil
	})
	return names, err
}

// ListSchemas returns schema names in a catalog.
func (c *Client) ListSchemas(ctx context.Context, catalog string) ([]string, error) {
	var names []string
	err := c.paginate(ctx, "/schemas", url.Values{"catalog_name": {catalog}}, func(raw json.RawMessage) error {
		var page struct {
			Schemas []struct {
				Name string `json:"name"`
			} `json:"schemas"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, x := range page.Schemas {
			names = append(names, x.Name)
		}
		return nil
	})
	return names, err
}

// ErrExists is returned when the catalog already has an object of this name.
var ErrExists = errors.New("already exists")

// CreateSchema makes a schema in a catalog.
func (c *Client) CreateSchema(ctx context.Context, catalog, name, comment string) error {
	body, err := json.Marshal(map[string]string{"catalog_name": catalog, "name": name, "comment": comment})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/schemas", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	switch {
	case resp.StatusCode/100 == 2:
		return nil
	case resp.StatusCode == http.StatusConflict || strings.Contains(string(b), "ALREADY_EXISTS"):
		return ErrExists
	case resp.StatusCode == http.StatusNotFound:
		return ErrNotFound
	}
	return fmt.Errorf("unity catalog /schemas: %s: %s", resp.Status, strings.TrimSpace(string(b)))
}

// ListTables returns tables in a schema.
func (c *Client) ListTables(ctx context.Context, catalog, schema string) ([]Table, error) {
	var out []Table
	err := c.paginate(ctx, "/tables", url.Values{"catalog_name": {catalog}, "schema_name": {schema}}, func(raw json.RawMessage) error {
		var page struct {
			Tables []Table `json:"tables"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		out = append(out, page.Tables...)
		return nil
	})
	return out, err
}

// GetTable returns one table by full name.
func (c *Client) GetTable(ctx context.Context, fullName string) (Table, error) {
	var t Table
	err := c.get(ctx, "/tables/"+url.PathEscape(fullName), nil, &t)
	return t, err
}

// ListVolumes returns the volumes of a schema.
func (c *Client) ListVolumes(ctx context.Context, catalog, schema string) ([]Asset, error) {
	return c.assets(ctx, "/volumes", "volumes", catalog, schema)
}

// ListFunctions returns the functions of a schema with their parameters.
func (c *Client) ListFunctions(ctx context.Context, catalog, schema string) ([]Asset, error) {
	return c.assets(ctx, "/functions", "functions", catalog, schema)
}

// ListModels returns the registered models of a schema.
func (c *Client) ListModels(ctx context.Context, catalog, schema string) ([]Asset, error) {
	return c.assets(ctx, "/models", "registered_models", catalog, schema)
}

func (c *Client) assets(ctx context.Context, path, key, catalog, schema string) ([]Asset, error) {
	var out []Asset
	err := c.paginate(ctx, path, url.Values{"catalog_name": {catalog}, "schema_name": {schema}}, func(raw json.RawMessage) error {
		var page map[string]json.RawMessage
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		if len(page[key]) == 0 {
			return nil // a schema without any
		}
		var list []struct {
			Name        string `json:"name"`
			Comment     string `json:"comment"`
			InputParams struct {
				Parameters []Column `json:"parameters"`
			} `json:"input_params"`
		}
		if err := json.Unmarshal(page[key], &list); err != nil {
			return err
		}
		for _, x := range list {
			out = append(out, Asset{Name: x.Name, Comment: x.Comment, Columns: x.InputParams.Parameters})
		}
		return nil
	})
	return out, err
}

func (c *Client) paginate(ctx context.Context, path string, q url.Values, page func(json.RawMessage) error) error {
	for i := 0; i < 1000; i++ {
		var raw json.RawMessage
		if err := c.get(ctx, path, q, &raw); err != nil {
			return err
		}
		if err := page(raw); err != nil {
			return err
		}
		var next struct {
			Token string `json:"next_page_token"`
		}
		_ = json.Unmarshal(raw, &next)
		if next.Token == "" {
			return nil
		}
		q.Set("page_token", next.Token)
	}
	return errors.New("too many pages")
}
