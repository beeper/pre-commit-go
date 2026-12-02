// Package mautrix is a stub of a mautrix version with login error kinds.
package mautrix

type LoginErrorKind string

const (
	LoginErrorKindUserInput   LoginErrorKind = "user_input"
	LoginErrorKindRemoteLimit LoginErrorKind = "remote_limit"
	LoginErrorKindInternal    LoginErrorKind = "internal"
)

type RespError struct {
	ErrCode        string
	Err            string
	StatusCode     int
	LoginErrorKind LoginErrorKind
}

func (e RespError) Error() string { return e.ErrCode + ": " + e.Err }

func (e RespError) WithMessage(msg string, args ...any) RespError { e.Err = msg; return e }

func (e RespError) WithLoginErrorKind(kind LoginErrorKind) RespError {
	e.LoginErrorKind = kind
	return e
}

var (
	MUnknown   = RespError{ErrCode: "M_UNKNOWN", StatusCode: 500}
	MForbidden = RespError{ErrCode: "M_FORBIDDEN", StatusCode: 403}
)
