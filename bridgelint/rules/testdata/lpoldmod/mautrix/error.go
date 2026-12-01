// Package mautrix is a stub of a mautrix version from before ErrLoginDisconnected and AutofillDomain.
package mautrix

type RespError struct {
	ErrCode    string
	Err        string
	StatusCode int
}

func (e RespError) Error() string { return e.ErrCode + ": " + e.Err }
