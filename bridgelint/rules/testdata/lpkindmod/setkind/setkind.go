package setkind

import (
	"context"
	"net/http"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2"
)

type CodeLogin struct{}

var _ bridgev2.LoginProcessUserInput = (*CodeLogin)(nil)

func (c *CodeLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) { return nil, nil }

func (c *CodeLogin) Cancel() {}

func (c *CodeLogin) SubmitUserInput(ctx context.Context, input map[string]string) (*bridgev2.LoginStep, error) { // want SubmitUserInput:".*"
	re := bridgev2.RespError{ErrCode: "FI.MAU.EX.BAD_CODE", Err: "Wrong code", StatusCode: http.StatusBadRequest}
	re.LoginErrorKind = mautrix.LoginErrorKindUserInput
	return nil, re
}
