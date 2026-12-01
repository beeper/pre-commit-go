package connector

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2"
)

var (
	ErrBadPassword  = bridgev2.RespError{ErrCode: "FI.MAU.EX.BAD_PASSWORD", Err: "Wrong password", StatusCode: http.StatusForbidden} // want `LP012: RespError returned from login method SubmitUserInput at connector.go:\d+ has no LoginErrorKind`
	ErrBadCode      = bridgev2.RespError{ErrCode: "FI.MAU.EX.BAD_CODE", Err: "Wrong code", StatusCode: http.StatusBadRequest, LoginErrorKind: mautrix.LoginErrorKindUserInput}
	ErrRateLimited  = bridgev2.RespError{ErrCode: "FI.MAU.EX.RATE_LIMITED", Err: "Try again later", StatusCode: http.StatusBadRequest}.WithLoginErrorKind(mautrix.LoginErrorKindRemoteLimit)
	ErrBanned       = bridgev2.WrapRespErr(errors.New("banned"), mautrix.MForbidden) // want `LP012: RespError returned from login method SubmitUserInput at connector.go:\d+ has no LoginErrorKind`
	ErrBannedTagged = bridgev2.WrapRespErr(errors.New("banned"), mautrix.MForbidden.WithLoginErrorKind(mautrix.LoginErrorKindUserInput))
	ErrChallenge    = bridgev2.RespError{ErrCode: "FI.MAU.EX.CHALLENGE", Err: "Challenge required", StatusCode: http.StatusBadRequest} // want `LP012: RespError returned from login method SubmitUserInput at connector.go:\d+ has no LoginErrorKind`
	ErrUpstream     = bridgev2.RespError{ErrCode: "FI.MAU.EX.UPSTREAM", Err: "Server error", StatusCode: http.StatusInternalServerError}
	ErrMapped       = bridgev2.RespError{ErrCode: "FI.MAU.EX.MAPPED", Err: "Mapped", StatusCode: http.StatusBadRequest} // want `LP012: RespError returned from login method SubmitUserInput at connector.go:\d+ has no LoginErrorKind`
	ErrMixed        = bridgev2.RespError{ErrCode: "FI.MAU.EX.MIXED", Err: "Mixed", StatusCode: http.StatusBadRequest}
	ErrPassedOn     = bridgev2.RespError{ErrCode: "FI.MAU.EX.PASSED_ON", Err: "Passed on", StatusCode: http.StatusBadRequest}
	ErrReassigned   = bridgev2.RespError{ErrCode: "FI.MAU.EX.REASSIGNED", Err: "Reassigned", StatusCode: http.StatusBadRequest}
	ErrUnknownUser  = bridgev2.RespError{ErrCode: "FI.MAU.EX.UNKNOWN_USER", Err: "Unknown user", StatusCode: http.StatusBadRequest}
	ErrLocal        = bridgev2.RespError{ErrCode: "FI.MAU.EX.LOCAL", Err: "Local", StatusCode: http.StatusBadRequest} // want `LP012: RespError returned from login method SubmitUserInput at connector.go:\d+ has no LoginErrorKind`
)

func init() {
	ErrReassigned = ErrReassigned.WithLoginErrorKind(mautrix.LoginErrorKindInternal)
}

type Connector struct{}

var _ bridgev2.NetworkConnector = (*Connector)(nil)

func (c *Connector) CreateLogin(ctx context.Context, flowID string) (bridgev2.LoginProcess, error) { // want CreateLogin:".*"
	if flowID != "password" {
		return nil, bridgev2.RespError{ErrCode: "FI.MAU.EX.UNKNOWN_FLOW", Err: "Unknown flow", StatusCode: http.StatusBadRequest} // want `LP012: RespError returned from login method CreateLogin has no LoginErrorKind`
	}
	return &PasswordLogin{}, nil
}

type PasswordLogin struct{}

var _ bridgev2.LoginProcessUserInput = (*PasswordLogin)(nil)

func (p *PasswordLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) { // want Start:".*"
	return nil, bridgev2.ErrLoginDisconnected
}

func (p *PasswordLogin) Cancel() {}

func (p *PasswordLogin) SubmitUserInput(ctx context.Context, input map[string]string) (*bridgev2.LoginStep, error) { // want SubmitUserInput:".*"
	err := errors.New(input["error"])
	switch input["case"] {
	case "literal":
		return nil, bridgev2.RespError{ErrCode: "FI.MAU.EX.NO_ACCOUNT", Err: "No account", StatusCode: http.StatusBadRequest} // want `LP012: RespError returned from login method SubmitUserInput has no LoginErrorKind`
	case "literal tagged":
		return nil, bridgev2.RespError{ErrCode: "FI.MAU.EX.NO_ACCOUNT", Err: "No account", StatusCode: http.StatusBadRequest, LoginErrorKind: mautrix.LoginErrorKindUserInput}
	case "var":
		return nil, ErrBadPassword
	case "var again":
		return nil, ErrBadPassword.WithMessage("Wrong password for %s", input["username"])
	case "var chained":
		return nil, ErrBadPassword.WithLoginErrorKind(mautrix.LoginErrorKindUserInput)
	case "var tagged":
		return nil, ErrBadCode.WithMessage("Wrong code")
	case "var chain tagged":
		return nil, ErrRateLimited
	case "standard":
		return nil, mautrix.MForbidden.WithMessage("Account suspended") // want `LP012: RespError returned from login method SubmitUserInput has no LoginErrorKind`
	case "wrapped":
		return nil, ErrBanned
	case "wrapped tagged":
		return nil, ErrBannedTagged
	case "wrap tagged target":
		return nil, bridgev2.WrapRespErr(err, mautrix.RespError(ErrBadCode))
	case "manual":
		return nil, bridgev2.WrapRespErrManual(err, "FI.MAU.EX.MANUAL", http.StatusBadRequest) // want `LP012: RespError returned from login method SubmitUserInput has no LoginErrorKind`
	case "manual tagged":
		return nil, bridgev2.WrapRespErrManual(err, "FI.MAU.EX.MANUAL", http.StatusBadRequest).WithLoginErrorKind(mautrix.LoginErrorKindInternal)
	case "errorf":
		return nil, fmt.Errorf("%w: %w", ErrChallenge, err)
	case "errorf later":
		return nil, fmt.Errorf("%w: %w", err, ErrUpstream)
	case "shared":
		return nil, bridgev2.ErrLoginCancelled
	case "mapper":
		return nil, mapLoginError(err)
	case "mixed mapper":
		return nil, mapMixed(err)
	case "passing mapper":
		return nil, mapPassingOn(err)
	case "reassigned":
		return nil, ErrReassigned
	case "local":
		local := ErrLocal
		return nil, local
	case "plain":
		return nil, err
	}
	return nil, nil
}

func mapLoginError(err error) error { // want mapLoginError:".*"
	if errors.Is(err, context.Canceled) {
		return ErrMapped
	}
	return fmt.Errorf("%w: %w", ErrMapped, err)
}

func mapMixed(err error) error { // want mapMixed:".*"
	if errors.Is(err, context.Canceled) {
		return ErrMixed
	}
	return ErrBadCode
}

func mapPassingOn(err error) error { // want mapPassingOn:".*"
	if errors.Is(err, context.Canceled) {
		return ErrPassedOn
	}
	return err
}

type Client struct{}

var _ bridgev2.NetworkAPI = (*Client)(nil)

func (c *Client) ResolveIdentifier(ctx context.Context, identifier string, createChat bool) (*bridgev2.ResolveIdentifierResponse, error) { // want ResolveIdentifier:".*"
	return nil, ErrUnknownUser
}
