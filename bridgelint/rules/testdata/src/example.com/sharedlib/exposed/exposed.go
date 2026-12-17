// Package exposed hands out its http.Client, so a bridge can give it a Transport of its own.
package exposed

import (
	"context"
	"net/http"
)

type Client struct {
	httpClient *http.Client
	token      string // want token:"runtimeField"
}

func NewClient(token string) *Client {
	return &Client{httpClient: &http.Client{}, token: token}
}

func (c *Client) HTTPClient() *http.Client {
	return c.httpClient
}

func (c *Client) Me(ctx context.Context) error {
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
