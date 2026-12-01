package connector

import (
	"context"
	"net/http"

	"maunium.net/go/mautrix/bridgev2"
)

var (
	ErrLoginDisconnected = bridgev2.RespError{ErrCode: "FI.MAU.EX.LOGIN_DISCONNECTED", Err: "Connection lost", StatusCode: http.StatusInternalServerError}
	ErrLoginCancelled    = bridgev2.RespError{ErrCode: "FI.MAU.EX.LOGIN_CANCELLED", Err: "Cancelled", StatusCode: http.StatusGone} // want `LP009: FI.MAU.EX.LOGIN_CANCELLED is a bridge-specific copy`
)

var credentialFields = []bridgev2.LoginInputDataField{
	{Type: bridgev2.LoginInputFieldTypeUsername, ID: "username"},
	{Type: bridgev2.LoginInputFieldTypePassword, ID: "password"},
}

type PasswordLogin struct{}

var _ bridgev2.LoginProcess = (*PasswordLogin)(nil)

func (p *PasswordLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) { // want Start:".*"
	return nil, bridgev2.RespError{ErrCode: "FI.MAU.EX.NO_ACCOUNT", Err: "No account", StatusCode: http.StatusBadRequest}
}

func (p *PasswordLogin) Cancel() {}
