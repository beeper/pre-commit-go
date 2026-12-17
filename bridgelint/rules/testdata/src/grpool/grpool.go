package grpool

import (
	"context"
	"net/http"
	"time"

	"example.com/poollib"
)

type Client struct {
	HTTP      *http.Client
	Media     *http.Client
	Token     string // want Token:`runtimeField`
	AppKey    string
	SessionID string
}

func NewClient(token string) *Client {
	return &Client{
		HTTP:   &http.Client{Timeout: 10 * time.Second},
		Media:  &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()},
		Token:  token,
		AppKey: "public-app-key",
	}
}

func (c *Client) Refresh(token string) {
	c.Token = token
}

// The client has no Transport, so it uses http.DefaultTransport.
func (c *Client) GetProfile(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/profile", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", c.Token)
	resp, err := c.HTTP.Do(req) // want `GR014: the request sets the X-Access-Token header from this login's state but goes through http.DefaultTransport`
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

var pushClient = &http.Client{
	Transport: &http.Transport{ForceAttemptHTTP2: true},
}

func (c *Client) Listen(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/push", nil)
	if err != nil {
		return err
	}
	c.setHeaders(req, true)
	resp, err := pushClient.Do(req) // want `GR014: the request sets the X-Access-Token header from this login's state but goes through package-level pushClient`
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (c *Client) setHeaders(req *http.Request, includeAuth bool) {
	req.Header.Set("User-Agent", "grpool/1.0")
	req.Header.Set("X-App-Key", c.AppKey)
	if includeAuth && c.Token != "" {
		req.Header.Set("X-Access-Token", c.Token)
	}
}

func (c *Client) Me(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/me", nil)
	if err != nil {
		return err
	}
	req.Header["Authorization"] = []string{"Bearer " + c.Token}
	resp, err := http.DefaultClient.Do(req) // want `GR014: the request sets the Authorization header from this login's state but goes through http.DefaultClient`
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// rpcClient copies the client to change its timeout, which keeps its transport.
func (c *Client) rpcClient(timeout time.Duration) *http.Client {
	client := c.HTTP
	if client == nil {
		client = &http.Client{}
	}
	if timeout > 0 {
		copied := *client
		copied.Timeout = timeout
		client = &copied
	}
	return client
}

func (c *Client) Call(ctx context.Context, timeout time.Duration) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/rpc", nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth("user", c.Token)
	resp, err := c.rpcClient(timeout).Do(req) // want `GR014: the request sets basic auth from this login's state`
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// The media client has its own cloned transport.
func (c *Client) Upload(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/upload", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", c.Token)
	resp, err := c.Media.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// The client comes from the caller.
func (c *Client) DoWith(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/me", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// A public CDN download only sets standard headers and constants.
func (c *Client) DownloadPublic(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "grpool/1.0")
	req.Header.Set("Range", "bytes=0-")
	req.Header.Set("X-Client", "grpool")
	resp, err := pushClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

var newHTTPClient func() *http.Client

// The client comes from a func var, which could return anything.
func (c *Client) Stream(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/stream", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", c.Token)
	resp, err := newHTTPClient().Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// The access header is only set when includeAuth is true; the verifier is a parameter, which could be
// anything.
func (c *Client) Poll(ctx context.Context, verifier string) error { // want Poll:`sharedPool\[1\]`
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/poll", nil)
	if err != nil {
		return err
	}
	c.setHeaders(req, false)
	req.Header.Set("X-Verifier", verifier)
	resp, err := (&http.Client{Timeout: time.Minute}).Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

type downloader struct {
	http *http.Client
}

func newDownloader() *downloader {
	d := &downloader{http: &http.Client{}}
	d.http.Transport = &http.Transport{}
	return d
}

// The client's Transport is replaced after it's built.
func (d *downloader) get(ctx context.Context, c *Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/file", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", c.Token)
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// SessionID is never set by the package, so nothing shows it differs between logins.
func (c *Client) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/ping", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Session", c.SessionID)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// The local client gets its own transport after it's built.
func (c *Client) Fetch(ctx context.Context) error {
	client := &http.Client{}
	client.Transport = &http.Transport{}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/fetch", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Access-Token", c.Token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (c *Client) ApproveAll(ctx context.Context, ids []string) error {
	if err := poollib.ApproveAll(ctx, c.Token, ids); err != nil { // want `GR014: poollib.ApproveAll puts this login's state in the X-Access-Token header and sends it through package-level apiClient`
		return err
	}
	if err := poollib.Approve(ctx, "constant", ids[0]); err != nil {
		return err
	}
	if err := poollib.Download(ctx, c.Token); err != nil {
		return err
	}
	if err := poollib.Owned(ctx, c.Token); err != nil {
		return err
	}
	return c.approve(ctx, c.Token, ids[0])
}

func (c *Client) approve(ctx context.Context, token, id string) error { // want approve:`sharedPool\[1\]`
	return poollib.Approve(ctx, token, id)
}

// The token is a parameter here, so it isn't known to be per-login state.
func ApproveWith(ctx context.Context, token, id string) error { // want ApproveWith:`sharedPool\[1\]`
	return poollib.Approve(ctx, token, id)
}

func (c *Client) Finish(ctx context.Context) error {
	res := poollib.Login(ctx)
	return poollib.Approve(ctx, res.Token, res.ID) // want `GR014: poollib.Approve puts this login's state in the X-Access-Token header`
}

// Config is decoded, never set in code.
func (c *Client) WithConfig(ctx context.Context, cfg *poollib.Config) error {
	return poollib.Approve(ctx, cfg.APIKey, "id")
}
