package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
)

var LPAnalyzer = &analysis.Analyzer{
	Name: "lp",
	Doc:  "login and provisioning rules (LP001-LP013): failures must be RespErrors with HTTP statuses that clients won't retry automatically",
	Run:  checks(runLP),

	Requires: []*analysis.Analyzer{NetAnalyzer, ErrAnalyzer},
}

// autoRetriedStatuses are the HTTP statuses that clients (mautrix-go's retryafter.Should, and the Beeper
// clients) retry automatically. Login and provisioning requests must not be retried behind the user's back.
var autoRetriedStatuses = map[int64]bool{429: true, 502: true, 503: true, 504: true}

const lp002Fmt = "RespError is sent as HTTP %d, which clients retry automatically; use 400 with M_LIMIT_EXCEEDED for rate limits, 500 for upstream failures or another 4xx for rejections"

// standardCodes maps standard Matrix error codes to their mautrix.RespError variables and default statuses.
var standardCodes = map[string]struct {
	name   string
	status int
}{
	"M_UNKNOWN":                   {"MUnknown", 500},
	"M_FORBIDDEN":                 {"MForbidden", 403},
	"M_UNRECOGNIZED":              {"MUnrecognized", 404},
	"M_UNKNOWN_TOKEN":             {"MUnknownToken", 401},
	"M_MISSING_TOKEN":             {"MMissingToken", 401},
	"M_BAD_JSON":                  {"MBadJSON", 400},
	"M_NOT_JSON":                  {"MNotJSON", 400},
	"M_NOT_FOUND":                 {"MNotFound", 404},
	"M_LIMIT_EXCEEDED":            {"MLimitExceeded", 429},
	"M_USER_DEACTIVATED":          {"MUserDeactivated", 0},
	"M_USER_IN_USE":               {"MUserInUse", 400},
	"M_INVALID_USERNAME":          {"MInvalidUsername", 400},
	"M_ROOM_IN_USE":               {"MRoomInUse", 400},
	"M_BAD_STATE":                 {"MBadState", 0},
	"M_TOO_LARGE":                 {"MTooLarge", 413},
	"M_EXCLUSIVE":                 {"MExclusive", 400},
	"M_UNSUPPORTED_ROOM_VERSION":  {"MUnsupportedRoomVersion", 0},
	"M_INCOMPATIBLE_ROOM_VERSION": {"MIncompatibleRoomVersion", 0},
	"M_INVALID_PARAM":             {"MInvalidParam", 400},
	"M_WRONG_ROOM_KEYS_VERSION":   {"MWrongRoomKeysVersion", 403},
	"M_URL_NOT_SET":               {"MURLNotSet", 0},
	"M_BAD_STATUS":                {"MBadStatus", 0},
	"M_CONNECTION_TIMEOUT":        {"MConnectionTimeout", 0},
	"M_CONNECTION_FAILED":         {"MConnectionFailed", 0},
}

func isRespErrorType(t types.Type) bool {
	return isNamed(t, pathBridgev2, "RespError") || isNamed(t, pathMautrix, "RespError")
}

// respErr is a RespError expression: a literal, a mautrix.M* variable, WrapRespErr or WrapRespErrManual,
// with the conversions and With...() calls around it. Every rule about what a RespError sends reads it
// from here, so they agree whichever way the value was built. The root is lit, std or manual when the code
// builds the value here, and any other expression, like a variable or a call, when it comes from somewhere
// else.
type respErr struct {
	chain
	std    *types.Var
	manual *ast.CallExpr

	code      string
	codeKnown bool
	// status is the expression that sets the HTTP status, or nil when the value keeps its default: statusVal
	// for a mautrix variable that has one, and 500 otherwise.
	status      ast.Expr
	statusVal   int64
	statusKnown bool
}

// parseRespErr reads e as a RespError expression. The nodes it's made of are recorded in seen, when given.
func parseRespErr(info *types.Info, e ast.Expr, seen map[ast.Node]bool) *respErr {
	c := &respErr{}
	c.chain = parseChain(info, e, isRespErrorType, seen, func(ch *chain, x ast.Expr) ast.Expr {
		switch x := x.(type) {
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				return x.X
			}
		case *ast.CallExpr:
			if arg, ok := conversionArg(info, x); ok {
				ch.inner = nil
				return arg
			}
			switch obj := calleeObj(info, x); {
			case isPkgFunc(obj, pathBridgev2, "WrapRespErr") && len(x.Args) == 2:
				ch.inner = nil
				return x.Args[1]
			case isPkgFunc(obj, pathBridgev2, "WrapRespErrManual") && len(x.Args) == 3:
				c.manual = x
			}
		case *ast.SelectorExpr:
			if seen != nil {
				seen[x.Sel] = true
			}
			c.std = mautrixRespVar(info, x)
		case *ast.Ident:
			c.std = mautrixRespVar(info, x)
		}
		return nil
	})
	switch {
	case c.lit != nil:
		code := c.fields["ErrCode"]
		c.code, c.codeKnown = constString(info, code)
		if sel, ok := unparen(code).(*ast.SelectorExpr); ok && !c.codeKnown && sel.Sel.Name == "ErrCode" {
			if v := mautrixRespVar(info, sel.X); v != nil {
				c.code, c.codeKnown = standardCodeOf(v.Name())
			}
		}
	case c.manual != nil:
		c.code, c.codeKnown = constString(info, c.manual.Args[1])
		c.status = c.manual.Args[2]
	case c.std != nil:
		c.code, c.codeKnown = standardCodeOf(c.std.Name())
	}
	if status, ok := c.arg("WithStatus", "StatusCode"); ok {
		c.status = status
	}
	if c.status != nil {
		c.statusVal, c.statusKnown = constInt(info, c.status)
	} else if sc := standardCodes[c.code]; c.std != nil && sc.status != 0 {
		c.statusVal, c.statusKnown = int64(sc.status), true
	}
	return c
}

// built reports whether the code builds the value here, so everything about it is known.
func (c *respErr) built() bool {
	return c.lit != nil || c.std != nil || c.manual != nil
}

// canRetry reports whether the value asks clients to retry, as direct media waiting on a phone does.
func (c *respErr) canRetry(info *types.Info) bool {
	e, _ := c.arg("WithCanRetry", "CanRetry")
	retry, _ := constBool(info, e)
	return retry
}

func (c *respErr) hasKind() bool {
	_, ok := c.arg("WithLoginErrorKind", "LoginErrorKind")
	return ok
}

// rewritable reports whether a method call on a RespError variable can take the literal's place. A call
// can't be addressed or stand in for an elided *RespError, and the variables' methods only set the
// message and status.
func (c *respErr) rewritable(pi *pkgInfo, info *types.Info) bool {
	if _, addressed := pi.outerValue(c.lit); addressed {
		return false
	}
	if _, isPtr := info.TypeOf(c.lit).(*types.Pointer); isPtr {
		return false
	}
	for name := range c.fields {
		if name != "ErrCode" && name != "Err" && name != "StatusCode" {
			return false
		}
	}
	return true
}

// mautrixRespVar returns the package-level RespError of mautrix that e names, like mautrix.MNotFound.
func mautrixRespVar(info *types.Info, e ast.Expr) *types.Var {
	if v := usedObj(info, e); isPkgVar(v) && v.Pkg().Path() == pathMautrix && isRespErrorType(v.Type()) {
		return v.(*types.Var)
	}
	return nil
}

func standardCodeOf(varName string) (string, bool) {
	for code, sc := range standardCodes {
		if sc.name == varName {
			return code, true
		}
	}
	return "", false
}

// eachRespErr calls fn for every outermost RespError expression in the package.
func eachRespErr(pass *analysis.Pass, fn func(c *respErr)) {
	info := pass.TypesInfo
	eachExpr(pass, func(e ast.Expr, seen map[ast.Node]bool) {
		switch e.(type) {
		case *ast.CallExpr, *ast.CompositeLit, *ast.UnaryExpr:
			if !isRespErrorType(info.TypeOf(e)) {
				return
			}
		case *ast.Ident, *ast.SelectorExpr:
			if mautrixRespVar(info, e) == nil {
				return
			}
		default:
			return
		}
		fn(parseRespErr(info, e, seen))
	})
}

// checkRespErr implements the rules about what one RespError sends: LP002, LP004, LP005, LP007 and LP009.
func checkRespErr(pass *analysis.Pass, pi *pkgInfo, c *respErr) {
	info := pass.TypesInfo
	file := enclosing[*ast.File](pi, c.node)
	if c.statusKnown && autoRetriedStatuses[c.statusVal] && !c.canRetry(info) && !inDirectMedia(pi, info, c.node) {
		switch {
		case c.status != nil:
			var opts []reportOpt
			if c.code == "M_LIMIT_EXCEEDED" && c.statusVal == 429 {
				// 400 with M_LIMIT_EXCEEDED still tells the client it was rate limited.
				opts = append(opts, withFix("Use 400", analysis.TextEdit{Pos: c.status.Pos(), End: c.status.End(), NewText: []byte(statusBadRequest(file))}))
			}
			report(pass, c.status, LP002, fmt.Sprintf(lp002Fmt, c.statusVal), opts...)
		case c.node != c.root:
			// A bare reference, like an errors.Is target, isn't a value being sent.
			report(pass, c.inner, LP002, fmt.Sprintf("mautrix.%s is sent as HTTP %d by default, which clients retry automatically; add WithStatus(400)", c.std.Name(), c.statusVal),
				withFix("Use 400", analysis.TextEdit{Pos: c.inner.End(), End: c.inner.End(), NewText: []byte(".WithStatus(" + statusBadRequest(file) + ")")}))
		}
	}

	if c.status != nil && !c.statusKnown && isPassthroughStatus(pass, c.status) {
		report(pass, c.status, LP004, "HTTP status copied from a network error code; map it to a fixed status (400 with M_LIMIT_EXCEEDED for rate limits, 401/403 for auth, 500 for upstream)")
	}

	if c.codeKnown && (c.lit != nil || c.manual != nil) {
		if varName, ok := sharedLoginErrorFor(pi, c.code); ok {
			if c.manual != nil {
				report(pass, c.manual.Args[1], LP009, lp009Msg(c.code, varName))
			} else {
				var opts []reportOpt
				if fix, ok := lp009Fix(pass, pi, file, c, varName); ok {
					opts = append(opts, fix)
				}
				report(pass, c.lit, LP009, lp009Msg(c.code, varName), opts...)
			}
		}
	}

	if c.lit == nil {
		return
	}
	// The mautrix variable for a standard code carries its status, so one finding covers a literal that
	// has the code and no status. In a login method a 404 means the login expired (LP011), so the
	// variables that send one aren't suggested there.
	sc, standard := standardCodes[c.code]
	standard = standard && c.codeKnown
	if standard && sc.status == 404 && (c.status == nil || c.statusKnown && c.statusVal == 404) {
		if fd := enclosing[*ast.FuncDecl](pi, c.lit); fd != nil && pi.scopes[fd]&ScopeLogin != 0 {
			standard = false
		}
	}
	var opts []reportOpt
	if standard {
		if fix, ok := lp007Fix(pass, pi, file, c, sc.name, sc.status); ok {
			opts = append(opts, fix)
		}
	}
	noStatus := c.status == nil && !passedAsData(info, pi, c.lit) && pass.Pkg.Path() != pathMautrix
	switch {
	case noStatus && standard && sc.status != 0:
		report(pass, c.lit, LP005, fmt.Sprintf("RespError literal for %s without StatusCode is sent as 500; use mautrix.%s.WithMessage(...) so the status can't drift from the code", c.code, sc.name), opts...)
	case noStatus:
		report(pass, c.lit, LP005, "RespError literal without StatusCode is sent as 500; set the status that matches the cause")
	case standard:
		report(pass, c.lit, LP007, fmt.Sprintf("RespError literal for %s; use mautrix.%s.WithMessage(...) so the status can't drift from the code", c.code, sc.name), opts...)
	}
}

func runLP(pass *analysis.Pass, pi *pkgInfo, cfg *Config) {
	ef := errFlowFor(pass, readLogin)
	if !pi.isBridge {
		return
	}
	info := pass.TypesInfo

	for _, fd := range pi.funcsWithScope(ScopeLogin | ScopeProvisioning) {
		idx := errorResultIndex(funcType(info, fd))
		if idx < 0 {
			continue
		}
		ef.returnedErrors(fd, idx, func(ret ast.Node, o errOrigin) {
			if o.kind == errRaw || o.kind == errConstructed && (o.hasCallee() || isFlowRejection(pass, pi, fd, ret)) {
				report(pass, ret, LP001, fmt.Sprintf("%s returns %s, which reaches clients as a bare 500 M_UNKNOWN; return a bridgev2.RespError with a matching status (or wrap with bridgev2.WrapRespErr)", fd.Name.Name, describeOrigin(pass.Fset, o)))
			}
		})
		if pi.scopes[fd]&ScopeLogin != 0 {
			checkDuplicateValidation(pass, pi, fd)
		}
	}

	runLPLogin(pass, pi)
	eachRespErr(pass, func(c *respErr) {
		checkRespErr(pass, pi, c)
	})
}

// passedAsData reports whether lit, or &lit, is the argument for an interface{} parameter, like the body
// of exhttp.WriteJSONResponse(w, status, body): it's serialized, and its StatusCode isn't what's sent.
func passedAsData(info *types.Info, pi *pkgInfo, lit *ast.CompositeLit) bool {
	arg, _ := pi.outerValue(lit)
	call, ok := pi.parents[arg].(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() || info.TypeOf(call.Fun) == nil {
		return false
	}
	sig, ok := info.TypeOf(call.Fun).Underlying().(*types.Signature)
	if !ok {
		return false
	}
	params := sig.Params()
	for i, a := range call.Args {
		if a != arg {
			continue
		}
		var t types.Type
		switch {
		case sig.Variadic() && i >= params.Len()-1:
			slice, ok := params.At(params.Len() - 1).Type().(*types.Slice)
			if !ok {
				return false
			}
			t = slice.Elem()
		case i < params.Len():
			t = params.At(i).Type()
		default:
			return false
		}
		iface, ok := t.Underlying().(*types.Interface)
		return ok && iface.Empty()
	}
	return false
}

func statusBadRequest(file *ast.File) string {
	if name, ok := importName(file, "net/http"); ok {
		return name + ".StatusBadRequest"
	}
	return "400"
}

func importName(file *ast.File, path string) (string, bool) {
	for _, imp := range file.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if p != path {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name, true
		}
		return path[strings.LastIndexByte(path, '/')+1:], true
	}
	return "", false
}

func lp007Fix(pass *analysis.Pass, pi *pkgInfo, file *ast.File, c *respErr, varName string, defaultStatus int) (reportOpt, bool) {
	info := pass.TypesInfo
	text, ok := varText(pass, pi, file, c, pathMautrix, varName)
	if !ok {
		return nil, false
	}
	status := c.fields["StatusCode"]
	statusVal, statusKnown := int64(defaultStatus), status == nil
	if status != nil {
		statusVal, statusKnown = constInt(info, status)
	}
	_, chained := c.methods["WithStatus"]
	switch {
	case chained:
	case c.code == "M_LIMIT_EXCEEDED" && statusKnown && statusVal == 429 && !c.canRetry(info) && !inDirectMedia(pi, info, c.lit):
		// mautrix.MLimitExceeded is 429, which LP002 rejects.
		text += ".WithStatus(" + statusBadRequest(file) + ")"
	case status != nil && !(statusKnown && statusVal == int64(defaultStatus)):
		text += ".WithStatus(" + nodeText(pass, status) + ")"
	}
	if isNamed(info.TypeOf(c.lit), pathBridgev2, "RespError") {
		bridgeName, ok := importName(file, pathBridgev2)
		if !ok {
			return nil, false
		}
		text = bridgeName + ".RespError(" + text + ")"
	}
	return withFix("Use mautrix."+varName, analysis.TextEdit{Pos: c.lit.Pos(), End: c.lit.End(), NewText: []byte(text)}), true
}

// varText returns the variable varName of the package at path, with the message of the literal c, as the
// text that replaces the literal.
func varText(pass *analysis.Pass, pi *pkgInfo, file *ast.File, c *respErr, path, varName string) (string, bool) {
	name, ok := importName(file, path)
	if !ok || !c.rewritable(pi, pass.TypesInfo) {
		return "", false
	}
	text := name + "." + varName
	if e, ok := c.fields["Err"]; ok {
		text += ".WithMessage(" + nodeText(pass, e) + ")"
	}
	return text, true
}

// isPassthroughStatus reports whether e is a network status code being used as the HTTP status, through
// a conversion like int(te.Code) if there is one.
func isPassthroughStatus(pass *analysis.Pass, e ast.Expr) bool {
	info := pass.TypesInfo
	if call, ok := unparen(e).(*ast.CallExpr); ok {
		if arg, ok := conversionArg(info, call); ok {
			e = arg
		}
	}
	return isNetworkStatusField(netOf(pass), info, e)
}

// isFlowRejection reports whether ret is how CreateLogin rejects a flow ID it doesn't know: it's directly
// in the default clause of a switch on the flow ID, or directly in the body or else branch of an if whose
// condition uses it. The flow ID comes straight from the client, so that error should be a 4xx.
func isFlowRejection(pass *analysis.Pass, pi *pkgInfo, fd *ast.FuncDecl, ret ast.Node) bool {
	if fd.Name.Name != "CreateLogin" || pi.scopes[fd]&ScopeLogin == 0 {
		return false
	}
	sig := funcType(pass.TypesInfo, fd)
	if sig == nil || sig.Params().Len() == 0 {
		return false
	}
	flowID := sig.Params().At(sig.Params().Len() - 1)
	if basic, ok := flowID.Type().(*types.Basic); !ok || basic.Kind() != types.String {
		return false
	}
	usesFlowID := func(e ast.Node) bool { return usesObj(pass.TypesInfo, e, flowID) }
	rejects := false
	pi.branches(ret, func(br branch) bool {
		switch x := br.stmt.(type) {
		case *ast.SwitchStmt:
			rejects = br.direct && br.clause.List == nil && x.Tag != nil && usesFlowID(x.Tag)
		case *ast.IfStmt:
			rejects = br.direct && usesFlowID(x.Cond)
		}
		return true
	})
	return rejects
}

// checkDuplicateValidation implements LP008.
func checkDuplicateValidation(pass *analysis.Pass, pi *pkgInfo, fd *ast.FuncDecl) {
	patterns := loginFieldPatterns(pass)
	if len(patterns) == 0 {
		return
	}
	info := pass.TypesInfo
	inspectFunc(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var pattern string
		var found bool
		obj := calleeObj(info, call)
		switch {
		case isPkgFunc(obj, "regexp", "MatchString") && len(call.Args) == 2:
			pattern, found = constString(info, call.Args[0])
		case obj != nil && obj.Name() == "MatchString" && isNamed(recvType(obj), "regexp", "Regexp"):
			if sel, ok := unparen(call.Fun).(*ast.SelectorExpr); ok {
				pattern, found = regexpPattern(info, pi, sel.X)
			}
		}
		if found && patterns[pattern] {
			report(pass, call, LP008, "this check duplicates the Pattern on the login field; drop it and let step validation handle the input")
		}
		return true
	})
}

func regexpPattern(info *types.Info, pi *pkgInfo, e ast.Expr) (string, bool) {
	e = unparen(e)
	switch x := e.(type) {
	case *ast.CallExpr:
		if isPkgFunc(calleeObj(info, x), "regexp", "MustCompile") {
			return stringArg(info, x, 0)
		}
	case *ast.Ident, *ast.SelectorExpr:
		if init := pi.initOf(usedObj(info, x)); init != nil {
			return regexpPattern(info, pi, init)
		}
	}
	return "", false
}

func loginFieldPatterns(pass *analysis.Pass) map[string]bool {
	info := pass.TypesInfo
	out := map[string]bool{}
	inspectFiles(pass, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || !isNamed(info.TypeOf(lit), pathBridgev2, "LoginInputDataField") && !isNamed(info.TypeOf(lit), pathBridgev2, "LoginCookieField") {
			return true
		}
		kv, ok := litField(lit, "Pattern")
		if !ok {
			return true
		}
		if s, ok := constString(info, kv.Value); ok && s != "" {
			out[s] = true
		} else if call, ok := unparen(kv.Value).(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "String" {
				if s, ok := regexpPattern(info, infoFor(pass), sel.X); ok {
					out[s] = true
				}
			}
		}
		return true
	})
	return out
}

// inDirectMedia reports whether the RespError expression e is in a direct media Download, or initialises a
// package-level variable that only direct media code uses. Media fetches are safe to retry, so the
// statuses clients retry automatically are the right ones there.
func inDirectMedia(pi *pkgInfo, info *types.Info, e ast.Expr) bool {
	if fd := enclosing[*ast.FuncDecl](pi, e); fd != nil {
		return pi.scopes[fd]&ScopeDirectMedia != 0
	}
	return usedOnlyInDirectMedia(pi, info, e)
}

// usedOnlyInDirectMedia reports whether e initialises a package-level variable that only direct media
// functions use, like a shared "not ready" error that Download returns.
func usedOnlyInDirectMedia(pi *pkgInfo, info *types.Info, e ast.Expr) bool {
	spec := enclosing[*ast.ValueSpec](pi, e)
	if spec == nil || pi.enclosingFunc(e) != nil {
		return false
	}
	objs := map[types.Object]bool{}
	for _, n := range spec.Names {
		if obj := info.Defs[n]; isPkgVar(obj) {
			objs[obj] = true
		}
	}
	if len(objs) == 0 {
		return false
	}
	used := false
	for id, obj := range info.Uses {
		if !objs[obj] {
			continue
		}
		used = true
		fd := enclosing[*ast.FuncDecl](pi, id)
		if fd == nil || pi.scopes[fd]&ScopeDirectMedia == 0 {
			return false
		}
	}
	return used
}
