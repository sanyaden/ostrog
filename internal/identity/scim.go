package identity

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
)

// SCIMProvider reads users and groups from a SCIM 2.0 service (RFC 7644).
// It only reads: Ostrog never writes to the identity provider.
type SCIMProvider struct {
	// BaseURL is the SCIM root, for example https://idp.example.com/scim/v2.
	BaseURL string
	// Token is sent as a bearer token.
	Token string
	// HTTP is the client to use. Nil means a client with a 30 second timeout.
	HTTP *http.Client
	// PageSize is the number of resources asked for per page. Zero means 100.
	PageSize int
	// UserIDAttribute selects the SCIM attribute used as the Ostrog user id:
	// "userName" (default), "id" or "externalId".
	UserIDAttribute string
}

type scimList struct {
	TotalResults int               `json:"totalResults"`
	ItemsPerPage int               `json:"itemsPerPage"`
	StartIndex   int               `json:"startIndex"`
	Resources    []json.RawMessage `json:"Resources"`
}

type scimUser struct {
	ID         string `json:"id"`
	ExternalID string `json:"externalId"`
	UserName   string `json:"userName"`
	Active     *bool  `json:"active"`
	UserType   string `json:"userType"`
	Emails     []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary"`
	} `json:"emails"`
	Enterprise struct {
		Department   string `json:"department"`
		Organization string `json:"organization"`
		Division     string `json:"division"`
		CostCenter   string `json:"costCenter"`
	} `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"`
}

type scimGroup struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	Members     []struct {
		Value string `json:"value"`
	} `json:"members"`
}

// maxSCIMPages bounds one listing, so a provider that never ends cannot hang a sync.
const maxSCIMPages = 10000

func (p SCIMProvider) list(ctx context.Context, resource string, each func(json.RawMessage) error) error {
	client := p.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	size := p.PageSize
	if size <= 0 {
		size = 100
	}
	base := strings.TrimRight(p.BaseURL, "/")
	start, got := 1, 0
	for page := 0; page < maxSCIMPages; page++ {
		q := url.Values{"startIndex": {fmt.Sprint(start)}, "count": {fmt.Sprint(size)}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+resource+"?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/scim+json, application/json")
		if p.Token != "" {
			req.Header.Set("Authorization", "Bearer "+p.Token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("scim %s: %w", resource, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		_ = resp.Body.Close()
		if err != nil {
			return fmt.Errorf("scim %s: %w", resource, err)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("scim %s: unexpected status %s", resource, resp.Status)
		}
		var l scimList
		if err := json.Unmarshal(body, &l); err != nil {
			return fmt.Errorf("scim %s: %w", resource, err)
		}
		for _, raw := range l.Resources {
			if err := each(raw); err != nil {
				return err
			}
		}
		got += len(l.Resources)
		if len(l.Resources) == 0 || got >= l.TotalResults {
			return nil
		}
		start += len(l.Resources)
	}
	return errors.New("scim " + resource + ": too many pages")
}

// Snapshot implements Provider.
func (p SCIMProvider) Snapshot(ctx context.Context) (Snapshot, error) {
	if p.BaseURL == "" {
		return Snapshot{}, errors.New("scim: base URL is required")
	}
	var snap Snapshot
	byResourceID := map[string]int{} // SCIM resource id -> index in snap.Users
	err := p.list(ctx, "Users", func(raw json.RawMessage) error {
		var u scimUser
		if err := json.Unmarshal(raw, &u); err != nil {
			return fmt.Errorf("scim user: %w", err)
		}
		id := u.UserName
		switch p.UserIDAttribute {
		case "id":
			id = u.ID
		case "externalId":
			id = u.ExternalID
		}
		su := SnapshotUser{ID: id, Active: u.Active == nil || *u.Active, Attributes: map[string]string{}}
		for _, e := range u.Emails {
			if su.Email == "" || e.Primary {
				su.Email = e.Value
			}
		}
		for k, v := range map[string]string{"department": u.Enterprise.Department, "organization": u.Enterprise.Organization,
			"division": u.Enterprise.Division, "cost_center": u.Enterprise.CostCenter, "user_type": u.UserType} {
			if v != "" {
				su.Attributes[k] = v
			}
		}
		byResourceID[u.ID] = len(snap.Users)
		snap.Users = append(snap.Users, su)
		return nil
	})
	if err != nil {
		return Snapshot{}, err
	}
	err = p.list(ctx, "Groups", func(raw json.RawMessage) error {
		var g scimGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return fmt.Errorf("scim group: %w", err)
		}
		if g.DisplayName == "" {
			return nil
		}
		snap.Groups = append(snap.Groups, g.DisplayName)
		for _, m := range g.Members {
			if i, ok := byResourceID[m.Value]; ok {
				snap.Users[i].Groups = append(snap.Users[i].Groups, g.DisplayName)
			}
		}
		return nil
	})
	if err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}
