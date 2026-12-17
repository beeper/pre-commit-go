package poollib

import (
	"context"
	"net/http"
	"time"
)

var apiClient = &http.Client{Timeout: 30 * time.Second}

// Approve sends token through a client shared by every caller.
func Approve(ctx context.Context, token, id string) error { // want Approve:`sharedPool\[1\]`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/approve/"+id, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", token)
	resp, err := apiClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// ApproveAll hands token on to Approve.
func ApproveAll(ctx context.Context, token string, ids []string) error { // want ApproveAll:`sharedPool\[1\]`
	for _, id := range ids {
		if err := Approve(ctx, token, id); err != nil {
			return err
		}
	}
	return nil
}

// Download only sends the ID, which isn't a credential header.
func Download(ctx context.Context, id string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/file/"+id, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", id)
	resp, err := apiClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Owned has its own transport.
func Owned(ctx context.Context, token string) error {
	client := &http.Client{Transport: &http.Transport{}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/me", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

type Result struct {
	Token string // want Token:`runtimeField`
	ID    string
}

type Config struct {
	APIKey string `json:"api_key"`
}

func Login(ctx context.Context) *Result {
	return &Result{Token: ctx.Value("token").(string), ID: "constant"}
}
