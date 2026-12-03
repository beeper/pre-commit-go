package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/typeutil"
)

type errKind int

const (
	errUnknown      errKind = iota // can't tell; never reported
	errGood                        // typed error, status, RespError, mapper output or nil
	errConstructed                 // errors.New or fmt.Errorf without wrapping anything typed
	errRaw                         // returned unchanged from a network or library call
	errJoin                        // errors.Join
	errInternal                    // from a call that can't reach the network; never reported
	errUnrecognised                // a RespError form the media proxy doesn't recognise, named by msg
)

type errOrigin struct {
	kind   errKind
	node   ast.Node
	msg    string
	callee types.Object
	helper *ast.FuncDecl
	// formatsErr is set when a constructed error formats another error or a status code into its text.
	formatsErr bool
	// formatsStatus is set when a constructed error formats a network status code into its text.
	formatsStatus bool
	// typed is set when a raw origin is a value of a network library's own error type, named by callee.
	typed bool
	// calleePkg and calleeFn name the raw origin when it's only known from another package's summary.
	calleePkg, calleeFn string
	// via names the function in another package of the module that the error came through.
	via string
	// partial is set when some of the returns the origin was picked from couldn't be classified.
	partial bool
}

func (o errOrigin) hasCallee() bool {
	return o.callee != nil || o.calleeFn != ""
}

func (o errOrigin) calleePkgName() string {
	if o.callee != nil && o.callee.Pkg() != nil {
		return o.callee.Pkg().Name()
	}
	return o.calleePkg
}

func (o errOrigin) calleeFuncName() string {
	if o.callee != nil {
		return o.callee.Name()
	}
	return o.calleeFn
}

func (o errOrigin) bad() bool {
	return o.kind == errConstructed || o.kind == errRaw || o.kind == errJoin || o.kind == errUnrecognised
}

// severity ranks bad origins for picking the one a function reports: a raw network error, then a plain
// error wrapping one, then one that formats an error or status code into its text, then the rest.
func (o errOrigin) severity() int {
	switch {
	case o.kind == errRaw, o.kind == errUnrecognised:
		return 4
	case o.kind == errConstructed && o.hasCallee():
		return 3
	case o.bad() && o.formatsErr:
		return 2
	case o.bad():
		return 1
	}
	return 0
}

type errFlow struct {
	pi      *pkgInfo
	info    *types.Info
	cfg     *Config
	mappers []string
	fo      *follower

	reading    errReading
	factPass   *analysis.Pass
	modulePath string
	net        *netReach

	// Set for direct media, where what matters is whether the media proxy can tell a transport error
	// from an upstream rejection.
	directMedia         bool
	transportMapped     bool
	bridgeRespErrMapped bool
}

func newErrFlow(pass *analysis.Pass, pi *pkgInfo, cfg *Config, mappers []string) *errFlow {
	return &errFlow{pi: pi, info: pi.pass.TypesInfo, cfg: cfg, mappers: mappers, net: netOf(pass), fo: newFollower(pi)}
}

// forDirectMedia makes ef classify errors the way the media proxy sees them. Errors from an HTTP client
// are transport errors, which it sends as 502 by itself (when the pinned mautrix does). Values of a
// network library's own error types are library errors, since those carry the upstream status. An error
// the function has already found not to be such a type is what the author chose to pass on. RespErrors
// the proxy doesn't recognise are reported like library errors.
func (ef *errFlow) forDirectMedia() *errFlow {
	ef.directMedia = true
	ef.transportMapped = !FrameworkLacks(FeatureMediaProxyNetworkErrors)
	ef.bridgeRespErrMapped = !FrameworkLacks(FeatureBridgeRespErrorAs)
	return ef
}

// unrecognisedRespError returns the origin of a RespError of type t that the media proxy sends as 404,
// since errors.AsType[mautrix.RespError] doesn't match it: a pointer to a mautrix.RespError, or a
// bridgev2.RespError before it had an As method.
func (ef *errFlow) unrecognisedRespError(t types.Type, node ast.Node) (errOrigin, bool) {
	if !ef.directMedia {
		return errOrigin{}, false
	}
	_, isPtr := t.(*types.Pointer)
	switch {
	case isPtr && isNamed(t, pathMautrix, "RespError"):
		return errOrigin{kind: errUnrecognised, node: node, msg: "a *mautrix.RespError"}, true
	case isNamed(t, pathBridgev2, "RespError") && !ef.bridgeRespErrMapped:
		return errOrigin{kind: errUnrecognised, node: node, msg: "a bridgev2.RespError", calleePkg: "bridgev2"}, true
	}
	return errOrigin{}, false
}

// errorResultIndex returns the index of the trailing error result, or -1.
func errorResultIndex(sig *types.Signature) int {
	if sig == nil || sig.Results().Len() == 0 {
		return -1
	}
	last := sig.Results().Len() - 1
	if isErrorInterface(sig.Results().At(last).Type()) {
		return last
	}
	return -1
}

// returnedErrors calls cb for each place result idx of fn comes from, a return statement or an assignment
// in a deferred closure, with what the error there is.
func (ef *errFlow) returnedErrors(fn ast.Node, idx int, cb func(node ast.Node, origin errOrigin)) {
	fr := ef.pi.frame(fn, ef.cfg.HelperDepth)
	srcs, _ := ef.fo.results(fr, idx, func(v *types.Var) flowAtom { return ef.settles(fr, v) })
	for _, s := range srcs {
		cb(s.node, ef.ofResult(fr, idx, s))
	}
}

// ofResult classifies one of the places a function's error result comes from.
func (ef *errFlow) ofResult(fr *frame, idx int, s source) errOrigin {
	o := ef.ofSource(s)
	// A raw sentinel is fine when a deferred closure replaces exactly that one:
	// `if errors.Is(err, v) { err = <status> }`. What it's replaced with is classified where it's assigned.
	if v, ok := o.callee.(*types.Var); ok && o.bad() && s.fr == fr {
		named := funcType(ef.info, fr.fn).Results().At(idx)
		mapped := false
		ef.pi.deferred(funcBody(fr.fn), func(lit *ast.FuncLit) {
			mapped = mapped || named.Name() != "" && !ef.pi.keeps(lit, named, func(cond ast.Node, want bool) bool {
				e, isExpr := cond.(ast.Expr)
				err, target, ok := errorsIsAs(ef.info, e)
				return isExpr && ok && !want && usedObj(ef.info, err) == named && usedObj(ef.info, target) == v
			})
		})
		if mapped {
			return errOrigin{kind: errGood}
		}
	}
	return o
}

func (ef *errFlow) ofSource(s source) errOrigin {
	switch {
	case s.settled, s.zero:
		return errOrigin{kind: errGood}
	case s.unknown:
		return errOrigin{}
	}
	done, ok := ef.fo.once(s)
	if !ok {
		return errOrigin{}
	}
	defer done()
	if s.call != nil {
		return ef.classifyCall(s.fr, s.call, s.idx)
	}
	return ef.classify(s.fr, s.expr)
}

// worst returns the origin to report for a value that can come from several places: the worst of them,
// marked partial when some couldn't be classified.
func (ef *errFlow) worst(srcs []source, classify func(s source) errOrigin) errOrigin {
	var worst errOrigin
	unknown, internal := len(srcs) == 0, false
	for _, s := range srcs {
		o := classify(s)
		unknown = unknown || o.kind == errUnknown || o.partial
		internal = internal || o.kind == errInternal
		if o.severity() > worst.severity() {
			worst = o
		}
	}
	switch {
	case worst.bad():
	case unknown:
		worst = errOrigin{}
	case internal:
		worst = errOrigin{kind: errInternal}
	default:
		worst = errOrigin{kind: errGood}
	}
	worst.partial = unknown
	return worst
}

// settles returns what a branch has to establish about the error v for it to need no mapping: it's nil,
// it contains a message status or RespError (or context.Canceled: the caller has gone away, so nobody
// sees it), or, for direct media, it isn't the library error type the function checked for.
func (ef *errFlow) settles(fr *frame, v *types.Var) flowAtom {
	return func(cond ast.Node, want bool) bool {
		if isNilTest(ef.info, cond, v, want) {
			return true
		}
		if e, isExpr := cond.(ast.Expr); isExpr && want {
			if err, target, ok := errorsIsAs(ef.info, e); ok && usedObj(ef.info, err) == v {
				if ef.isStatusTarget(target) || isPkgFunc(usedObj(ef.info, target), "context", "Canceled") {
					return true
				}
			}
		}
		return ef.directMedia && ef.rulesOutLibType(fr, cond, want, v)
	}
}

// isStatusTarget matches the second argument of errors.Is (a status value) or errors.As (a pointer to
// a status variable).
func (ef *errFlow) isStatusTarget(arg ast.Expr) bool {
	if u, ok := unparen(arg).(*ast.UnaryExpr); ok && u.Op == token.AND {
		t := ef.info.TypeOf(u.X)
		if ptr, ok := t.(*types.Pointer); ok {
			t = ptr.Elem()
		}
		return t != nil && (isNamed(t, pathBridgev2, "MessageStatus") || isRespErrorType(t))
	}
	return ef.isStatusExpr(arg)
}

func (ef *errFlow) classify(fr *frame, e ast.Expr) errOrigin {
	e = unparen(e)
	if t := ef.info.TypeOf(e); t != nil && !isErrorInterface(t) {
		if _, isTuple := t.(*types.Tuple); !isTuple {
			if tn := ef.libErrorType(t); tn != nil {
				return errOrigin{kind: errRaw, node: e, callee: tn, typed: true}
			}
			if o, ok := ef.unrecognisedRespError(t, e); ok {
				return o
			}
			return errOrigin{kind: errGood}
		}
	}
	switch x := e.(type) {
	case *ast.Ident:
		if x.Name == "nil" {
			return errOrigin{kind: errGood}
		}
		v, ok := ef.info.Uses[x].(*types.Var)
		if !ok {
			return errOrigin{}
		}
		if isPkgVar(v) {
			return ef.classifyPkgVar(fr, v, x)
		}
		srcs, _ := ef.fo.held(fr, v, x, ef.settles(fr, v))
		return ef.worst(srcs, ef.ofSource)
	case *ast.SelectorExpr:
		if v, ok := ef.info.Uses[x.Sel].(*types.Var); ok && isPkgVar(v) {
			return ef.classifyPkgVar(fr, v, x)
		}
		return errOrigin{}
	case *ast.CallExpr:
		return ef.classifyCall(fr, x, -1)
	}
	return errOrigin{}
}

func (ef *errFlow) classifyPkgVar(fr *frame, v *types.Var, node ast.Node) errOrigin {
	if v.Pkg() == ef.pi.pass.Pkg {
		init := ef.pi.pkgVar(v).init
		if init == nil {
			return errOrigin{}
		}
		o := ef.classify(ef.pi.frame(nil, fr.depth), init)
		if o.kind == errConstructed {
			o.node = node
			o.msg = fmt.Sprintf("%s (%q)", v.Name(), o.msg)
		}
		return o
	}
	// The media proxy maps its own errors itself.
	if v.Pkg().Path() != pathMediaproxy && ef.net.pkgReaches(v.Pkg()) {
		return errOrigin{kind: errRaw, node: node, callee: v}
	}
	return errOrigin{kind: errGood}
}

func (ef *errFlow) classifyCall(fr *frame, call *ast.CallExpr, idx int) errOrigin {
	if tv, ok := ef.info.Types[call.Fun]; ok && tv.IsType() {
		return errOrigin{kind: errGood}
	}
	callee := typeutil.Callee(ef.info, call)
	f, ok := callee.(*types.Func)
	if !ok {
		return errOrigin{}
	}
	f = f.Origin()
	sig := f.Type().(*types.Signature)
	if idx < 0 {
		idx = sig.Results().Len() - 1
	}
	if idx < 0 || idx >= sig.Results().Len() {
		return errOrigin{}
	}
	if result := sig.Results().At(idx).Type(); !isErrorInterface(result) {
		if !isErrorType(result) {
			return errOrigin{}
		}
		if o, ok := ef.unrecognisedRespError(result, call); ok {
			return o
		}
		return errOrigin{kind: errGood}
	}
	switch {
	case isPkgFunc(f, "errors", "New"):
		msg, _ := stringArg(ef.info, call, 0)
		return errOrigin{kind: errConstructed, node: call, msg: msg}
	case isPkgFunc(f, "errors", "Join"):
		return errOrigin{kind: errJoin, node: call}
	case isPkgFunc(f, "fmt", "Errorf"):
		return ef.classifyErrorf(fr, call)
	case isPkgFunc(f, "errors", "Unwrap"):
		return errOrigin{}
	}
	if matchesQualified(f, ef.mappers) {
		return errOrigin{kind: errGood}
	}
	if ef.pi.decls[f] != nil {
		inner, leave := ef.fo.enter(fr, call)
		if inner == nil {
			return errOrigin{}
		}
		defer leave()
		return ef.resultOrigin(inner, idx)
	}
	if f.Pkg() == nil {
		return errOrigin{}
	}
	if ef.inModule(f.Pkg().Path()) {
		if idx != sig.Results().Len()-1 {
			return errOrigin{}
		}
		return ef.importedOrigin(f, call)
	}
	// Errors from library functions that can reach the network are network errors; the rest (parsers,
	// converters, local stores) are internal.
	if ef.net.mightReach(f, false) {
		if ef.transportMapped && isHTTPClientCall(f) {
			return errOrigin{kind: errGood}
		}
		return errOrigin{kind: errRaw, node: call, callee: f}
	}
	return errOrigin{kind: errInternal}
}

// resultOrigin returns the worst error the function in fr can return as result idx.
func (ef *errFlow) resultOrigin(fr *frame, idx int) errOrigin {
	srcs, complete := ef.fo.results(fr, idx, func(v *types.Var) flowAtom { return ef.settles(fr, v) })
	o := ef.worst(srcs, func(s source) errOrigin { return ef.ofResult(fr, idx, s) })
	o.partial = o.partial || !complete
	switch {
	case !o.bad() && o.partial:
		o.kind = errUnknown
	case !o.bad():
		o.kind = errInternal
	case o.helper == nil && o.via == "":
		o.helper = fr.decl
	}
	return o
}

// isHTTPRoundTrip matches calls that send an HTTP request: net/http's helpers, and Do/RoundTrip methods
// taking a *Request on any client (fhttp and other net/http forks). The context comes from the request,
// so they don't take one themselves.
func isHTTPRoundTrip(f *types.Func) bool {
	if f.Pkg() == nil {
		return false
	}
	sig, ok := f.Type().(*types.Signature)
	if !ok {
		return false
	}
	if sig.Recv() == nil {
		return isPkgFunc(f, "net/http", httpHelpers...)
	}
	if f.Name() != "Do" && f.Name() != "RoundTrip" {
		return false
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if ptr, ok := sig.Params().At(i).Type().(*types.Pointer); ok && isHTTPStruct(ptr.Elem(), "Request") {
			return true
		}
	}
	return false
}

func (ef *errFlow) classifyErrorf(fr *frame, call *ast.CallExpr) errOrigin {
	format, ok := stringArg(ef.info, call, 0)
	o := errOrigin{kind: errConstructed, node: call, msg: format}
	for _, arg := range call.Args[1:] {
		// Package-level sentinels have fixed text, so formatting one doesn't leak anything.
		if t := ef.info.TypeOf(arg); isErrorType(t) && !isPkgVar(usedObj(ef.info, arg)) {
			o.formatsErr = true
		}
		if isNetworkStatusField(ef.net, ef.info, arg) {
			o.formatsErr, o.formatsStatus = true, true
		}
	}
	if !ok {
		return o
	}
	for _, argIdx := range wrapVerbArgs(format) {
		if argIdx+1 >= len(call.Args) {
			continue
		}
		inner := ef.classify(fr, call.Args[argIdx+1])
		if !inner.bad() {
			return errOrigin{kind: inner.kind, formatsErr: o.formatsErr, partial: inner.partial}
		}
		o.partial = o.partial || inner.partial
		o.formatsStatus = o.formatsStatus || inner.formatsStatus
		if inner.kind == errRaw {
			o.callee, o.calleePkg, o.calleeFn, o.via, o.typed = inner.callee, inner.calleePkg, inner.calleeFn, inner.via, inner.typed
		}
	}
	return o
}

func netOf(pass *analysis.Pass) *netReach {
	r, _ := pass.ResultOf[NetAnalyzer].(*netReach)
	return r
}

// isNetworkStatusField reports whether e reads a status or code field of an HTTP response or of a type
// from a network library. Those are protocol-level numbers: formatting one into an error message puts it
// in front of users, and copying one into a RespError sends it as the HTTP status.
func isNetworkStatusField(net *netReach, info *types.Info, e ast.Expr) bool {
	if isHTTPResponseStatus(info, e) {
		return true
	}
	sel, ok := unparen(e).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "Status", "StatusCode", "Code":
	default:
		return false
	}
	selection, ok := info.Selections[sel]
	if !ok || selection.Kind() != types.FieldVal {
		return false
	}
	named := namedType(selection.Recv())
	return named != nil && named.Obj().Pkg() != nil && net.pkgReaches(named.Obj().Pkg())
}

// wrapVerbArgs returns the operand indexes consumed by %w verbs.
func wrapVerbArgs(format string) []int {
	var out []int
	arg := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
	flags:
		for i < len(format) {
			switch c := format[i]; {
			case strings.IndexByte("+-# 0123456789.", c) >= 0:
				i++
			case c == '*':
				arg++
				i++
			case c == '[':
				n, end, ok := explicitArgIndex(format, i)
				if !ok {
					break flags
				}
				arg, i = n, end
			default:
				break flags
			}
		}
		if i >= len(format) || format[i] == '%' {
			continue
		}
		if format[i] == 'w' {
			out = append(out, arg)
		}
		arg++
	}
	return out
}

// explicitArgIndex parses an argument index like "[2]" at i, returning the zero-based operand it selects
// and the offset after the "]".
func explicitArgIndex(format string, i int) (arg, end int, ok bool) {
	j := i + 1
	n := 0
	for j < len(format) && format[j] >= '0' && format[j] <= '9' {
		n = n*10 + int(format[j]-'0')
		j++
	}
	if n < 1 || j >= len(format) || format[j] != ']' {
		return 0, i, false
	}
	return n - 1, j + 1, true
}

func stringArg(info *types.Info, call *ast.CallExpr, i int) (string, bool) {
	if i >= len(call.Args) {
		return "", false
	}
	return constString(info, call.Args[i])
}

func describeOrigin(fset *token.FileSet, o errOrigin) string {
	var s string
	switch o.kind {
	case errConstructed:
		if o.msg != "" {
			s = fmt.Sprintf("plain error %q", o.msg)
		} else {
			s = "plain error"
		}
		if o.hasCallee() {
			s += fmt.Sprintf(" wrapping a raw %s error", o.calleePkgName())
		}
	case errRaw:
		if o.typed {
			s = fmt.Sprintf("a %s.%s", o.calleePkgName(), o.calleeFuncName())
		} else if o.hasCallee() {
			s = fmt.Sprintf("raw error from %s.%s", o.calleePkgName(), o.calleeFuncName())
		} else {
			s = "raw library error"
		}
	case errJoin:
		s = "errors.Join result"
	case errUnrecognised:
		s = o.msg
	}
	if o.helper != nil {
		s += fmt.Sprintf(" (via %s at %s)", o.helper.Name.Name, shortPos(fset, o.node))
	} else if o.via != "" {
		s += fmt.Sprintf(" (via %s at %s)", o.via, shortPos(fset, o.node))
	}
	return s
}

func shortPos(fset *token.FileSet, n ast.Node) string {
	if n == nil {
		return "?"
	}
	p := fset.Position(n.Pos())
	name := p.Filename
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	return fmt.Sprintf("%s:%d", name, p.Line)
}

func takesContext(sig *types.Signature) bool {
	for i := 0; i < sig.Params().Len(); i++ {
		if isNamed(sig.Params().At(i).Type(), "context", "Context") {
			return true
		}
	}
	return false
}
