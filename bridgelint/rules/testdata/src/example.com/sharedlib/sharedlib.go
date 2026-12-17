package sharedlib

import (
	"context"
	"net/http"
	"time"
)

// Client keeps its http.Client private and builds it with no Transport, so every Client sends through
// http.DefaultTransport.
type Client struct {
	httpClient *http.Client
	token      string // want token:"runtimeField"
}

func NewClient(token string) *Client {
	return &Client{httpClient: &http.Client{Timeout: 30 * time.Second}, token: token}
}

func (c Client) do(ctx context.Context, req *http.Request) error { // want do:`sharedPoolReq\[1\]`
	req = req.WithContext(ctx)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (c Client) doWithToken(ctx context.Context, req *http.Request) error { // want doWithToken:`libPool\(0\)`
	req.Header.Set("X-Access-Token", c.token)
	return c.do(ctx, req)
}

func (c *Client) Me(ctx context.Context) error { // want Me:`libPool\(1\)`
	req, err := http.NewRequest(http.MethodGet, "https://example.com/me", nil)
	if err != nil {
		return err
	}
	return c.doWithToken(ctx, req)
}

func (c *Client) Sync(ctx context.Context) error { // want Sync:`libPool\(2\)`
	return c.Me(ctx)
}

// Upload sets the token itself.
func (c *Client) Upload(ctx context.Context) error { // want Upload:`libPool\(0\)`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/upload", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Status sends no credentials.
func (c *Client) Status(ctx context.Context) error {
	req, err := http.NewRequest(http.MethodGet, "https://example.com/status", nil)
	if err != nil {
		return err
	}
	return c.do(ctx, req)
}

// Configurable lets the bridge replace its http.Client.
type Configurable struct {
	HTTPClient *http.Client
	token      string // want token:"runtimeField"
}

func NewConfigurable(token string) *Configurable {
	return &Configurable{HTTPClient: &http.Client{}, token: token}
}

func (c *Configurable) Me(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/me", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", c.token)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Injected uses the http.Client it's built with, when there is one.
type Injected struct {
	httpClient *http.Client
	token      string // want token:"runtimeField"
}

func NewInjected(token string, hc *http.Client) *Injected {
	if hc == nil {
		hc = &http.Client{}
	}
	return &Injected{httpClient: hc, token: token}
}

func (c *Injected) Me(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/me", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", c.token)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
