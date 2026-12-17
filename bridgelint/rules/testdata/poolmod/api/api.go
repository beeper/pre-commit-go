package api

import (
	"context"
	"net/http"
	"time"
)

type Client struct {
	http  *http.Client
	token string // want token:`runtimeField`
}

func NewClient(token string) *Client {
	return &Client{http: &http.Client{Timeout: 10 * time.Second}, token: token}
}

// send makes the request it's handed, so a caller that sets credentials on it is reported.
func (c *Client) send(ctx context.Context, req *http.Request) error { // want send:`sharedPoolReq\[1\]`
	resp, err := c.http.Do(req.WithContext(ctx))
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (c *Client) sendAuthed(ctx context.Context, req *http.Request) error {
	req.Header.Set("X-Access-Token", c.token)
	return c.send(ctx, req) // want `GR014: the request sets the X-Access-Token header from this login's state and Client.send sends it through http.DefaultTransport`
}

func (c *Client) Settings(ctx context.Context) error {
	req, err := http.NewRequest(http.MethodGet, "https://example.com/settings", nil)
	if err != nil {
		return err
	}
	return c.sendAuthed(ctx, req)
}

func (c *Client) Version(ctx context.Context) error {
	req, err := http.NewRequest(http.MethodGet, "https://example.com/version", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	return c.send(ctx, req)
}
