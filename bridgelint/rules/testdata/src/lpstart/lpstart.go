package lpstart

import (
	"context"
	"errors"

	"example.com/netlib"
	"maunium.net/go/mautrix/bridgev2"
)

var passwordStep = &bridgev2.LoginStep{
	Type:   bridgev2.LoginStepTypeUserInput,
	StepID: "password",
}

// Start reaches the network before returning a form.
type PrepareLogin struct{ cli *netlib.Client }

func (p *PrepareLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) { // want `LP013: Start reaches the network \(p.cli.Send at lpstart.go:20\) and then returns a user_input step \(lpstart.go:23\)`
	if _, err := p.cli.Send(ctx, "prepare"); err != nil {
		return nil, errNoStep
	}
	return &bridgev2.LoginStep{
		Type:   bridgev2.LoginStepTypeUserInput,
		StepID: "username",
	}, nil
}

func (p *PrepareLogin) Cancel() {}

// A static first step is fine.
type StaticLogin struct{ cli *netlib.Client }

func (s *StaticLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	return passwordStep, nil
}

func (s *StaticLogin) SubmitUserInput(ctx context.Context, input map[string]string) (*bridgev2.LoginStep, error) {
	if _, err := s.cli.Send(ctx, input["password"]); err != nil {
		return nil, errNoStep
	}
	return &bridgev2.LoginStep{Type: bridgev2.LoginStepTypeComplete}, nil
}

func (s *StaticLogin) Cancel() {}

// The network call is in a helper Start hands off to, through StartWithParams; reported once.
type HelperLogin struct{ cli *netlib.Client }

func (h *HelperLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	return h.StartWithParams(ctx, bridgev2.LoginStartParams{})
}

func (h *HelperLogin) StartWithParams(ctx context.Context, params bridgev2.LoginStartParams) (*bridgev2.LoginStep, error) { // want `LP013: StartWithParams reaches the network \(h.cli.Fetch at lpstart.go:62 in proceed\) and then returns a cookies step \(lpstart.go:70\)`
	if params.Override != nil {
		return passwordStep, nil
	}
	return h.proceed(ctx)
}

func (h *HelperLogin) proceed(ctx context.Context) (*bridgev2.LoginStep, error) {
	err := h.cli.Fetch(ctx)
	if err != nil {
		return nil, errNoStep
	}
	return cookieStep(), nil
}

func cookieStep() *bridgev2.LoginStep {
	return &bridgev2.LoginStep{Type: bridgev2.LoginStepTypeCookies}
}

func (h *HelperLogin) Cancel() {}

// A QR code has to come from the network, so the first step is exempt.
type QRLogin struct{ cli *netlib.Client }

func (q *QRLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	code, err := q.cli.Send(ctx, "qr")
	if err != nil {
		return nil, errNoStep
	}
	return makeQRStep(code), nil
}

func makeQRStep(code string) *bridgev2.LoginStep {
	return &bridgev2.LoginStep{
		Type:                 bridgev2.LoginStepTypeDisplayAndWait,
		DisplayAndWaitParams: &bridgev2.LoginDisplayAndWaitParams{Type: "qr", Data: code},
	}
}

func (q *QRLogin) Wait(ctx context.Context) (*bridgev2.LoginStep, error) { return nil, nil }
func (q *QRLogin) Cancel()                                               {}

// Implementing Wait doesn't exempt a Start that returns a form after a request.
type WaitingLogin struct{ cli *netlib.Client }

func (w *WaitingLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) { // want `LP013: Start reaches the network \(w.cli.Connect at lpstart.go:101\) and then returns a user_input step \(lpstart.go:11\)`
	var step *bridgev2.LoginStep
	if err := w.cli.Connect(ctx); err != nil {
		return nil, errNoStep
	}
	step = passwordStep
	return step, nil
}

func (w *WaitingLogin) Wait(ctx context.Context) (*bridgev2.LoginStep, error) {
	return &bridgev2.LoginStep{Type: bridgev2.LoginStepTypeDisplayAndWait}, nil
}

func (w *WaitingLogin) Cancel() {}

// A form on one branch and a QR code after a request on another: the form isn't returned after the
// request, so nothing is reported.
type PhoneOrQRLogin struct {
	cli       *netlib.Client
	phoneCode bool
}

func (l *PhoneOrQRLogin) StartWithParams(ctx context.Context, params bridgev2.LoginStartParams) (*bridgev2.LoginStep, error) {
	if l.phoneCode {
		return passwordStep, nil
	}
	code, err := l.cli.Send(ctx, "qr")
	if err != nil {
		return nil, errNoStep
	}
	return makeQRStep(code), nil
}

func (l *PhoneOrQRLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	return l.StartWithParams(ctx, bridgev2.LoginStartParams{})
}

func (l *PhoneOrQRLogin) Cancel() {}

// A helper that returns a form or a QR code from a request: the step is assigned from it, and the
// helper's own paths decide. Here only the QR code follows the request.
type AssignedLogin struct{ cli *netlib.Client }

func (a *AssignedLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	step, err := a.firstStep(ctx, false)
	if err != nil {
		return nil, errNoStep
	}
	return step, nil
}

func (a *AssignedLogin) firstStep(ctx context.Context, form bool) (*bridgev2.LoginStep, error) {
	if form {
		return passwordStep, nil
	}
	code, err := a.cli.Send(ctx, "qr")
	if err != nil {
		return nil, errNoStep
	}
	return makeQRStep(code), nil
}

func (a *AssignedLogin) Cancel() {}

// A step kept in a field can't be classified, so it's not reported.
type LibraryStepLogin struct {
	cli   *netlib.Client
	field *bridgev2.LoginStep
}

func (l *LibraryStepLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	if err := l.cli.Connect(ctx); err != nil {
		return nil, errNoStep
	}
	return l.stepFromField(), nil
}

func (l *LibraryStepLogin) stepFromField() *bridgev2.LoginStep {
	return l.field
}

func (l *LibraryStepLogin) Cancel() {}

var errNoStep = errors.New("no step")

// A request in a goroutine isn't on the path to the return.
type BackgroundLogin struct{ cli *netlib.Client }

func (b *BackgroundLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	go b.cli.Connect(context.Background())
	return passwordStep, nil
}

func (b *BackgroundLogin) Cancel() {}

// StartWithOverride that auto-submits a saved identifier is reported too: the request is made before
// the user picks anything.
type OverrideLogin struct{ cli *netlib.Client }

func (o *OverrideLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	return passwordStep, nil
}

func (o *OverrideLogin) StartWithOverride(ctx context.Context, override *bridgev2.UserLogin) (*bridgev2.LoginStep, error) { // want `LP013: StartWithOverride reaches the network \(o.cli.Send at lpstart.go:207 in submit\) and then returns a user_input step \(lpstart.go:210\)`
	return o.submit(ctx)
}

func (o *OverrideLogin) submit(ctx context.Context) (*bridgev2.LoginStep, error) {
	if _, err := o.cli.Send(ctx, "code"); err != nil {
		return nil, errNoStep
	}
	return &bridgev2.LoginStep{
		Type:   bridgev2.LoginStepTypeUserInput,
		StepID: "code",
	}, nil
}

func (o *OverrideLogin) Cancel() {}

// Building a client that's handed a dial func doesn't make a request.
type ClientLogin struct{ cli *netlib.Client }

func (c *ClientLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	c.cli = netlib.NewWithDialer()
	return passwordStep, nil
}

func (c *ClientLogin) Cancel() {}

// Setting another field of the step keeps its type; setting Type makes it unknown.
type FieldLogin struct {
	cli *netlib.Client
	qr  bool
}

func (f *FieldLogin) Start(ctx context.Context) (*bridgev2.LoginStep, error) { // want `LP013: Start reaches the network \(f.cli.Fetch at lpstart.go:\d+\) and then returns a user_input step`
	if err := f.cli.Fetch(ctx); err != nil {
		return nil, errNoStep
	}
	step := &bridgev2.LoginStep{Type: bridgev2.LoginStepTypeUserInput}
	step.StepID = "username"
	return step, nil
}

func (f *FieldLogin) StartWithOverride(ctx context.Context, override *bridgev2.UserLogin) (*bridgev2.LoginStep, error) {
	code, err := f.cli.Send(ctx, "qr")
	if err != nil {
		return nil, errNoStep
	}
	step := &bridgev2.LoginStep{Type: bridgev2.LoginStepTypeUserInput}
	if f.qr {
		step.Type = bridgev2.LoginStepTypeDisplayAndWait
		step.DisplayAndWaitParams = &bridgev2.LoginDisplayAndWaitParams{Data: code}
	}
	return step, nil
}

func (f *FieldLogin) Cancel() {}
