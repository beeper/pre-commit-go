// Package bridgev2 is a minimal stub of maunium.net/go/mautrix/bridgev2 for bridgelint tests.
package bridgev2

import (
	"context"
	"errors"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2/status"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/mediaproxy"
)

type MessageStatus struct {
	Status        event.MessageStatus
	ErrorReason   event.MessageStatusReason
	InternalError error
	Message       string
	IsCertain     bool
	SendNotice    bool
}

func (ms MessageStatus) Error() string { return ms.Message }

func (ms MessageStatus) WithSendNotice(send bool) MessageStatus   { ms.SendNotice = send; return ms }
func (ms MessageStatus) WithIsCertain(certain bool) MessageStatus { ms.IsCertain = certain; return ms }
func (ms MessageStatus) WithMessage(msg string) MessageStatus     { ms.Message = msg; return ms }
func (ms MessageStatus) WithStatus(s event.MessageStatus) MessageStatus {
	ms.Status = s
	return ms
}
func (ms MessageStatus) WithErrorReason(r event.MessageStatusReason) MessageStatus {
	ms.ErrorReason = r
	return ms
}
func (ms MessageStatus) WithErrorAsMessage() MessageStatus { return ms }

type HumanError interface {
	error
	HumanError() string
}

func WrapErrorInStatus(err error) MessageStatus { return MessageStatus{InternalError: err} }

var (
	ErrNotLoggedIn            = errors.New("not logged in")
	ErrUnsupportedMessageType = WrapErrorInStatus(errors.New("unsupported message type")).WithErrorReason(event.MessageStatusUnsupported)
	ErrMediaTooLarge          = WrapErrorInStatus(errors.New("too large")).WithErrorReason(event.MessageStatusUnsupported)
)

type RespError mautrix.RespError

func (re RespError) Error() string { return re.Err }

func (re RespError) WithMessage(msg string, args ...any) RespError { re.Err = msg; return re }

var (
	ErrLoginCancelled    = RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_CANCELLED", Err: "Login process was cancelled", StatusCode: 410}
	ErrLoginTimedOut     = RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_TIMED_OUT", Err: "Login process timed out", StatusCode: 410}
	ErrLoginDisconnected = RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_DISCONNECTED", Err: "Disconnected from server during login", StatusCode: 410}
)

func WrapRespErr(err error, target mautrix.RespError) RespError {
	return RespError{ErrCode: target.ErrCode, Err: err.Error(), StatusCode: target.StatusCode}
}

func WrapRespErrManual(err error, code string, status int) RespError {
	return RespError{ErrCode: code, Err: err.Error(), StatusCode: status}
}

type BridgeStateQueue struct{}

func (bsq *BridgeStateQueue) Send(state status.BridgeState) {}

type UserLogin struct {
	BridgeState *BridgeStateQueue
}

type MatrixMessage struct{ Content string }
type MatrixViewLimitedMedia struct{ Content string }
type MatrixMessageResponse struct{}
type MatrixEdit struct{}
type MatrixReaction struct{}
type MatrixMessageRemove struct{}
type ResolveIdentifierResponse struct{}
type LoginStepType string

const (
	LoginStepTypeUserInput      LoginStepType = "user_input"
	LoginStepTypeCookies        LoginStepType = "cookies"
	LoginStepTypeDisplayAndWait LoginStepType = "display_and_wait"
	LoginStepTypeWebAuthn       LoginStepType = "webauthn"
	LoginStepTypeComplete       LoginStepType = "complete"
)

type LoginDisplayAndWaitParams struct {
	Type string
	Data string
}

type LoginUserInputParams struct {
	Fields []LoginInputDataField
}

type LoginStep struct {
	Type                 LoginStepType
	StepID               string
	DisplayAndWaitParams *LoginDisplayAndWaitParams
	UserInputParams      *LoginUserInputParams
}
type LoginFlow struct{}

type NetworkAPI interface {
	Connect(ctx context.Context)
	Disconnect()
	IsLoggedIn() bool
	LogoutRemote(ctx context.Context)
	HandleMatrixMessage(ctx context.Context, msg *MatrixMessage) (*MatrixMessageResponse, error)
}

type EditHandlingNetworkAPI interface {
	NetworkAPI
	HandleMatrixEdit(ctx context.Context, msg *MatrixEdit) error
}

type ReactionHandlingNetworkAPI interface {
	NetworkAPI
	HandleMatrixReaction(ctx context.Context, msg *MatrixReaction) error
}

type IdentifierResolvingNetworkAPI interface {
	NetworkAPI
	ResolveIdentifier(ctx context.Context, identifier string, createChat bool) (*ResolveIdentifierResponse, error)
}

type NetworkConnector interface {
	GetLoginFlows() []LoginFlow
	CreateLogin(ctx context.Context, user any, flowID string) (LoginProcess, error)
}

type DirectMediableNetwork interface {
	NetworkConnector
	SetUseDirectMedia()
	Download(ctx context.Context, mediaID string, params map[string]string) (mediaproxy.GetMediaResponse, error)
}

type LoginProcess interface {
	Start(ctx context.Context) (*LoginStep, error)
	Cancel()
}

type LoginProcessWithOverride interface {
	LoginProcess
	StartWithOverride(ctx context.Context, override *UserLogin) (*LoginStep, error)
}

type LoginStartParams struct {
	Override *UserLogin
}

type LoginProcessWithParams interface {
	LoginProcess
	StartWithParams(ctx context.Context, params LoginStartParams) (*LoginStep, error)
}

type LoginProcessDisplayAndWait interface {
	LoginProcess
	Wait(ctx context.Context) (*LoginStep, error)
}

type LoginProcessUserInput interface {
	LoginProcess
	SubmitUserInput(ctx context.Context, input map[string]string) (*LoginStep, error)
}

type LoginInputFieldType string

const (
	LoginInputFieldTypeUsername    LoginInputFieldType = "username"
	LoginInputFieldTypePassword    LoginInputFieldType = "password"
	LoginInputFieldTypePhoneNumber LoginInputFieldType = "phone_number"
	LoginInputFieldTypeEmail       LoginInputFieldType = "email"
	LoginInputFieldType2FACode     LoginInputFieldType = "2fa_code"
	LoginInputFieldTypeSelect      LoginInputFieldType = "select"
	LoginInputFieldTypeURL         LoginInputFieldType = "url"
	LoginInputFieldTypeDomain      LoginInputFieldType = "domain"
)

type LoginInputDataField struct {
	Type           LoginInputFieldType
	ID             string
	Name           string
	AutofillDomain string
	Pattern        string
}

type Bridge struct{}

func (br *Bridge) QueueRemoteEvent(login *UserLogin, evt any) {}

type Avatar struct {
	ID     string
	Get    func() ([]byte, error)
	Remove bool
	MXC    string
	Hash   [32]byte
}
