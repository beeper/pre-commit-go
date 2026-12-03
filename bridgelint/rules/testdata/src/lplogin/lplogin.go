package lplogin

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2"
)

var (
	ErrLoginDisconnected = bridgev2.RespError{ErrCode: "FI.MAU.EX.LOGIN_DISCONNECTED", Err: "Connection lost during login", StatusCode: http.StatusInternalServerError} // want `LP009: FI.MAU.EX.LOGIN_DISCONNECTED is a bridge-specific copy of a shared login error`
	ErrLoginTimedOut     = bridgev2.RespError{ErrCode: "FI.MAU.EX.LOGIN_TIMED_OUT", StatusCode: http.StatusGone}                                                        // want `LP009: FI.MAU.EX.LOGIN_TIMED_OUT is a bridge-specific copy`
	ErrLoginCancelled    = bridgev2.RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_CANCELLED", Err: "Cancelled", StatusCode: http.StatusGone}                                  // want `LP009: FI.MAU.BRIDGE.LOGIN_CANCELLED is a bridge-specific copy`
	ErrLoginFormatted    = bridgev2.RespError{ErrCode: "FI.MAU.EX.LOGIN_CANCELLED", Err: "100% cancelled", StatusCode: http.StatusGone}                                 // want `LP009: FI.MAU.EX.LOGIN_CANCELLED is a bridge-specific copy`
	ErrLoginPtr          = &bridgev2.RespError{ErrCode: "FI.MAU.EX.LOGIN_CANCELLED", Err: "Cancelled", StatusCode: http.StatusGone}                                     // want `LP009: FI.MAU.EX.LOGIN_CANCELLED is a bridge-specific copy`
	ErrQRCancelled       = bridgev2.RespError{ErrCode: "FI.MAU.EX.QR_LOGIN_CANCELLED", Err: "Cancelled in the app", StatusCode: http.StatusBadRequest}
	ErrShared            = bridgev2.ErrLoginDisconnected.WithMessage("Connection lost during login")

	ErrUserNotFound = bridgev2.RespError{ErrCode: "FI.MAU.EX.USER_NOT_FOUND", Err: "No such user", StatusCode: http.StatusNotFound}
	ErrNotFoundOK   = bridgev2.RespError(mautrix.MNotFound.WithMessage("No such user").WithStatus(http.StatusBadRequest))
)

func wrapDisconnected(err error) error {
	return bridgev2.WrapRespErrManual(err, "FI.MAU.EX.LOGIN_DISCONNECTED", http.StatusInternalServerError) // want `LP009: FI.MAU.EX.LOGIN_DISCONNECTED is a bridge-specific copy`
}

var (
	errUpstreamNotFound = errors.New("not found")
	errUpstreamOther    = errors.New("other")
)

func mapLoginError(err error) error {
	mapped := bridgev2.RespError(mautrix.MUnknown.WithMessage("Login failed"))
	switch {
	case errors.Is(err, errUpstreamNotFound):
		mapped = bridgev2.RespError(mautrix.MNotFound.WithMessage("Account not found"))
	case errors.Is(err, errUpstreamOther):
		mapped = bridgev2.RespError(mautrix.MForbidden.WithMessage("Rejected"))
	}
	return fmt.Errorf("%w: %w", mapped, err)
}

func notFound(msg string) error {
	if msg == "" {
		return nil
	}
	return bridgev2.RespError(mautrix.MNotFound.WithMessage(msg))
}

func mapProvisioningError(err error) error {
	return bridgev2.WrapRespErr(err, mautrix.MNotFound)
}

type PasswordLogin struct{}

var _ bridgev2.LoginProcessUserInput = (*PasswordLogin)(nil)

func (p *PasswordLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	_ = []bridgev2.LoginInputDataField{
		{Type: bridgev2.LoginInputFieldTypeUsername, ID: "username", Name: "Username"}, // want `LP010: username login field without AutofillDomain`
		{Type: bridgev2.LoginInputFieldTypePassword, ID: "password", Name: "Password"}, // want `LP010: password login field without AutofillDomain`
		{Type: "email", ID: "email", Name: "Email"},                                    // want `LP010: email login field without AutofillDomain`
		{Type: bridgev2.LoginInputFieldTypePhoneNumber, ID: "phone", Name: "Phone", AutofillDomain: "example.com"},
		{Type: bridgev2.LoginInputFieldType2FACode, ID: "code", Name: "Code"},
	}
	_ = []bridgev2.LoginInputDataField{
		{Type: bridgev2.LoginInputFieldTypePassword, ID: "pin", Name: "PIN"},
	}
	_ = []bridgev2.LoginInputDataField{
		{Type: bridgev2.LoginInputFieldTypeSelect, ID: "network", Name: "Network"},
		{Type: bridgev2.LoginInputFieldTypeUsername, ID: "nick", Name: "Nick"},
		{Type: bridgev2.LoginInputFieldTypePassword, ID: "password", Name: "Password"},
	}
	return nil, nil
}

func (p *PasswordLogin) Cancel() {}

func (p *PasswordLogin) SubmitUserInput(ctx context.Context, input map[string]string) (*bridgev2.LoginStep, error) {
	switch input["case"] {
	case "direct":
		return nil, mautrix.MNotFound.WithMessage("No such user") // want `LP011: SubmitUserInput can return a 404 RespError, which clients read as the login having expired`
	case "converted":
		return nil, bridgev2.RespError(mautrix.MNotFound.WithMessage("No such user")) // want `LP011: SubmitUserInput can return a 404 RespError`
	case "var":
		return nil, ErrUserNotFound // want `LP011: SubmitUserInput can return a 404 RespError \(from lplogin.go:\d+\)`
	case "helper":
		return nil, notFound("No such user") // want `LP011: SubmitUserInput can return a 404 RespError \(from lplogin.go:\d+\)`
	case "local":
		err := notFound("No such user")
		return nil, err // want `LP011: SubmitUserInput can return a 404 RespError`
	case "mapper":
		return nil, mapLoginError(errUpstreamNotFound)
	case "reassigned":
		err := notFound("No such user")
		if errors.Is(err, mautrix.MNotFound) {
			err = bridgev2.ErrLoginTimedOut
		}
		return nil, err
	case "status":
		return nil, ErrNotFoundOK
	case "manual":
		return nil, bridgev2.WrapRespErrManual(errUpstreamOther, "FI.MAU.EX.GONE", http.StatusNotFound) // want `LP011: SubmitUserInput can return a 404 RespError`
	case "shared":
		return nil, bridgev2.ErrLoginTimedOut
	case "branches":
		err := notFound("No such user")
		if input["username"] == "" {
			err = ErrUserNotFound
		}
		return nil, err // want `LP011: SubmitUserInput can return a 404 RespError`
	case "message":
		mapped := mautrix.MNotFound.WithMessage("No such user")
		mapped = mapped.WithMessage("No such account")
		return nil, mapped // want `LP011: SubmitUserInput can return a 404 RespError`
	case "restatused":
		mapped := mautrix.MNotFound.WithMessage("No such user")
		mapped = mapped.WithStatus(http.StatusBadRequest)
		return nil, mapped
	case "tuple":
		return p.fail() // want `LP011: SubmitUserInput can return a 404 RespError \(from lplogin.go:\d+\)`
	case "param":
		return nil, passOn(ErrUserNotFound) // want `LP011: SubmitUserInput can return a 404 RespError \(from lplogin.go:\d+\)`
	case "param other":
		return nil, passOn(ErrNotFoundOK)
	case "literal":
		return nil, bridgev2.RespError{ErrCode: "M_NOT_FOUND", Err: "No such user"} // want `LP005: RespError literal without StatusCode is sent as 500; set the status`
	case "literal 404":
		return nil, bridgev2.RespError{ErrCode: "M_NOT_FOUND", Err: "No such user", StatusCode: http.StatusNotFound} // want `LP011: SubmitUserInput can return a 404 RespError`
	case "literal 400":
		return nil, bridgev2.RespError{ErrCode: "M_NOT_FOUND", Err: "No such user", StatusCode: http.StatusBadRequest} // want `LP007: RespError literal for M_NOT_FOUND`
	}
	return nil, nil
}

func (p *PasswordLogin) fail() (*bridgev2.LoginStep, error) {
	return nil, ErrUserNotFound
}

func passOn(err error) error {
	return err
}

type Client struct{}

var _ bridgev2.IdentifierResolvingNetworkAPI = (*Client)(nil)

func (c *Client) Connect(ctx context.Context)      {}
func (c *Client) Disconnect()                      {}
func (c *Client) IsLoggedIn() bool                 { return true }
func (c *Client) LogoutRemote(ctx context.Context) {}
func (c *Client) HandleMatrixMessage(ctx context.Context, msg *bridgev2.MatrixMessage) (*bridgev2.MatrixMessageResponse, error) {
	return nil, nil
}

// An unknown user is a 404 in provisioning.
func (c *Client) ResolveIdentifier(ctx context.Context, identifier string, createChat bool) (*bridgev2.ResolveIdentifierResponse, error) {
	if identifier == "" {
		return nil, ErrUserNotFound
	}
	return nil, mapProvisioningError(errUpstreamNotFound)
}
