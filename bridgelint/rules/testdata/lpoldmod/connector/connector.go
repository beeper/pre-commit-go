package connector

import (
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
