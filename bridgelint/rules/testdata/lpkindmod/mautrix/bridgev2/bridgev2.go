package bridgev2

import (
	"context"

	"maunium.net/go/mautrix"
)

type RespError mautrix.RespError

func (re RespError) Error() string { return re.Err }

func (re RespError) WithMessage(msg string, args ...any) RespError { re.Err = msg; return re }

func (re RespError) WithLoginErrorKind(kind mautrix.LoginErrorKind) RespError {
	re.LoginErrorKind = kind
	return re
}

var (
	ErrLoginCancelled    = RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_CANCELLED", Err: "Login process was cancelled", StatusCode: 410, LoginErrorKind: "abandoned"}
	ErrLoginDisconnected = RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_DISCONNECTED", Err: "Disconnected from server during login", StatusCode: 410}
)

func WrapRespErr(err error, target mautrix.RespError) RespError {
	return RespError{ErrCode: target.ErrCode, Err: err.Error(), StatusCode: target.StatusCode, LoginErrorKind: target.LoginErrorKind}
}

func WrapRespErrManual(err error, code string, status int) RespError {
	return RespError{ErrCode: code, Err: err.Error(), StatusCode: status}
}

type LoginStep struct{}

type LoginProcess interface {
	Start(ctx context.Context) (*LoginStep, error)
	Cancel()
}

type LoginProcessUserInput interface {
	LoginProcess
	SubmitUserInput(ctx context.Context, input map[string]string) (*LoginStep, error)
}

type NetworkConnector interface {
	CreateLogin(ctx context.Context, flowID string) (LoginProcess, error)
}

type ResolveIdentifierResponse struct{}

type NetworkAPI interface {
	ResolveIdentifier(ctx context.Context, identifier string, createChat bool) (*ResolveIdentifierResponse, error)
}
