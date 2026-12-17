package login

import (
	"context"

	"example.com/sharedlib"
	"maunium.net/go/mautrix/bridgev2"
)

type Login struct{}

var _ bridgev2.LoginProcess = (*Login)(nil)

func (l *Login) Start(ctx context.Context) (*bridgev2.LoginStep, error) { return nil, nil }
func (l *Login) Cancel()                                                {}

func (l *Login) Submit(ctx context.Context, token string) error {
	client := sharedlib.NewClient(token)
	return client.Me(ctx) // want `GR014: sharedlib.Client.Me sends this login's credentials`
}
