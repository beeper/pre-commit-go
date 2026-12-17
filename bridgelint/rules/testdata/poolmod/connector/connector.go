package connector

import (
	"context"
	"net/http"

	"example.com/sharedlib"
	"example.com/sharedlib/exposed"
	"maunium.net/go/mautrix/bridgev2"
)

type Connector struct {
	shared *sharedlib.Client
}

func (c *Connector) GetLoginFlows() []bridgev2.LoginFlow { return nil }
func (c *Connector) CreateLogin(ctx context.Context, user any, flowID string) (bridgev2.LoginProcess, error) {
	return &Login{main: c}, nil
}

func (c *Connector) Start(token string) {
	c.shared = sharedlib.NewClient(token)
}

type Client struct {
	Main         *Connector
	api          *sharedlib.Client
	configurable *sharedlib.Configurable
	injected     *sharedlib.Injected
	exposed      *exposed.Client
	fromMain     *sharedlib.Client
}

var _ bridgev2.NetworkAPI = (*Client)(nil)

func (c *Connector) LoadUserLogin(token string) *Client {
	cl := &Client{
		Main:         c,
		api:          sharedlib.NewClient(token),
		configurable: sharedlib.NewConfigurable(token),
		injected:     sharedlib.NewInjected(token, &http.Client{Transport: &http.Transport{}}),
		exposed:      exposed.NewClient(token),
	}
	cl.configurable.HTTPClient = &http.Client{Transport: &http.Transport{}}
	cl.exposed.HTTPClient().Transport = &http.Transport{}
	cl.fromMain = c.shared
	return cl
}

func (c *Client) Connect(ctx context.Context) {
	_ = c.api.Me(ctx)   // want `GR014: sharedlib.Client.Me sends this login's credentials through http.DefaultTransport \(an http.Client with no Transport\), a connection pool shared by every login on the process; give the library client its own http.Transport`
	_ = c.api.Sync(ctx) // want `GR014: sharedlib.Client.Sync sends this login's credentials`
	api := c.api
	_ = api.Upload(ctx) // want `GR014: sharedlib.Client.Upload sends this login's credentials`
	_ = c.api.Me(ctx)
	_ = c.api.Status(ctx)
	_ = c.configurable.Me(ctx)
	_ = c.injected.Me(ctx)
	_ = c.exposed.Me(ctx)
	// A client kept by the connector is shared by every login, so its credentials aren't one login's.
	_ = c.Main.shared.Me(ctx)
	_ = c.fromMain.Me(ctx)
}

func (c *Client) Disconnect()                      {}
func (c *Client) IsLoggedIn() bool                 { return true }
func (c *Client) LogoutRemote(ctx context.Context) {}
func (c *Client) HandleMatrixMessage(ctx context.Context, msg *bridgev2.MatrixMessage) (*bridgev2.MatrixMessageResponse, error) {
	return nil, nil
}

type Login struct {
	main *Connector
}

func (l *Login) Start(ctx context.Context) (*bridgev2.LoginStep, error) { return nil, nil }
func (l *Login) Cancel()                                                {}

// Submit's call is the package's second to Me, and each library method is reported once per package.
func (l *Login) Submit(ctx context.Context, token string) error {
	client := sharedlib.NewClient(token)
	return client.Me(ctx)
}

// checkToken isn't a method of a login, so where its client comes from can't be told.
func checkToken(ctx context.Context, token string) error {
	client := sharedlib.NewClient(token)
	return client.Me(ctx)
}
