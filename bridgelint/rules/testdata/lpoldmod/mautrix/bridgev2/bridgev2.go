package bridgev2

import (
	"context"

	"maunium.net/go/mautrix"
)

type RespError mautrix.RespError

func (re RespError) Error() string { return re.Err }

var ErrLoginCancelled = RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_CANCELLED", Err: "Login process was cancelled", StatusCode: 410}

type LoginInputFieldType string

const (
	LoginInputFieldTypeUsername LoginInputFieldType = "username"
	LoginInputFieldTypePassword LoginInputFieldType = "password"
)

type LoginInputDataField struct {
	Type LoginInputFieldType
	ID   string
}

type LoginStep struct{}

type LoginProcess interface {
	Start(ctx context.Context) (*LoginStep, error)
	Cancel()
}
