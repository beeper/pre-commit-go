package rules

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
)

var LPAnalyzer = &analysis.Analyzer{
	Name: "lp",
	Doc:  "login and provisioning rules (LP001-LP013): failures must be RespErrors with HTTP statuses that clients won't retry automatically",
	Run:  runLP,

	Requires:  []*analysis.Analyzer{NetAnalyzer},
	FactTypes: []analysis.Fact{new(lpErrFact)},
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

type respErr struct {
	node        ast.Node
	lit         *ast.CompositeLit
	fields      map[string]ast.Expr
	code        string
	codeKnown   bool
	msg         string
	status      ast.Expr
	statusVal   int64
	statusKnown bool
}

func runLP(pass *analysis.Pass) (any, error) {
	if len(pass.Files) == 0 {
		return nil, nil
	}
	if err := ConfigError(pass); err != nil {
		return nil, err
	}
	pi := infoFor(pass)
	cfg := ConfigFor(pass)
	ef := newErrFlow(pass, pi, cfg, cfg.LoginMappers).withFacts(pass, newLPFact)
	if !pi.isBridge {
		return nil, nil
	}
	info := pass.TypesInfo

	for _, fd := range pi.funcsWithScope(ScopeLogin | ScopeProvisioning) {
		idx := errorResultIndex(funcType(info, fd))
		if idx < 0 {
			continue
		}
		ef.returnedErrors(fd, idx, func(ret *ast.ReturnStmt, o errOrigin) {
			if o.kind == errRaw || o.kind == errConstructed && (o.hasCallee() || isFlowRejection(pass, pi, fd, ret)) {
				report(pass, ret, LP001, fmt.Sprintf("%s returns %s, which reaches clients as a bare 500 M_UNKNOWN; return a bridgev2.RespError with a matching status (or wrap with bridgev2.WrapRespErr)", fd.Name.Name, describeOrigin(pass.Fset, o)))
			}
		})
		if pi.scopes[fd]&ScopeLogin != 0 {
			checkDuplicateValidation(pass, pi, fd)
		}
	}

	runLPLogin(pass, pi)
	for _, f := range pass.Files {
		if isTestFile(pass, f) {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if isRespErrorType(info.TypeOf(x)) {
					checkRespErrLit(pass, pi, f, x)
				}
			case *ast.CallExpr:
				checkRespErrCall(pass, pi, f, x)
			case *ast.SelectorExpr:
				checkDefaultLimitExceeded(pass, pi, f, x)
			}
			return true
		})
	}
	return nil, nil
}

func parseRespErrLit(info *types.Info, lit *ast.CompositeLit) *respErr {
	re := &respErr{node: lit, lit: lit, fields: map[string]ast.Expr{}}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				re.fields[key.Name] = kv.Value
			}
		}
	}
	if e, ok := re.fields["ErrCode"]; ok {
		re.code, re.codeKnown = constString(info, e)
		if !re.codeKnown {
			if name, ok := standardVarSelector(info, e); ok {
				for code, sc := range standardCodes {
					if sc.name == name {
						re.code, re.codeKnown = code, true
					}
				}
			}
		}
	}
	if e, ok := re.fields["Err"]; ok {
		re.msg, _ = constString(info, e)
	}
	if e, ok := re.fields["StatusCode"]; ok {
		re.status = e
		re.statusVal, re.statusKnown = constInt(info, e)
	}
	return re
}

// standardVarSelector matches mautrix.MLimitExceeded.ErrCode and returns "MLimitExceeded".
func standardVarSelector(info *types.Info, e ast.Expr) (string, bool) {
	sel, ok := unparen(e).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ErrCode" {
		return "", false
	}
	inner, ok := sel.X.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	obj := info.Uses[inner.Sel]
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != pathMautrix {
		return "", false
	}
	return obj.Name(), true
}

func checkRespErrLit(pass *analysis.Pass, pi *pkgInfo, file *ast.File, lit *ast.CompositeLit) {
	info := pass.TypesInfo
	re := parseRespErrLit(info, lit)
	// LP002
	if re.statusKnown && !isTrue(info, re.fields["CanRetry"]) && !retriesWanted(pi, info, lit) {
		checkStatusArg(pass, file, re.status, re.statusVal, re.code == "M_LIMIT_EXCEEDED")
	}

	// LP004
	if re.status != nil && !re.statusKnown && isPassthroughStatus(pass, re.status) {
		report(pass, re.status, LP004, "HTTP status copied from a network error code; map it to a fixed status (400 with M_LIMIT_EXCEEDED for rate limits, 401/403 for auth, 500 for upstream)")
	}

	// LP005
	if re.status == nil && !parentCallsWithStatus(pi, lit) && !passedAsData(info, pi, lit) && pass.Pkg.Path() != pathMautrix {
		report(pass, lit, LP005, "RespError literal without StatusCode is sent as 500; set the status that matches the cause")
	}

	// LP007
	if sc, ok := standardCodes[re.code]; ok && re.codeKnown {
		msg := fmt.Sprintf("RespError literal for %s; use mautrix.%s.WithMessage(...) so the status can't drift from the code", re.code, sc.name)
		var opts []reportOpt
		if fix, ok := lp007Fix(pass, pi, file, re, sc.name, sc.status); ok {
			opts = append(opts, fix)
		}
		report(pass, lit, LP007, msg, opts...)
	}
}

func parentCallsWithStatus(pi *pkgInfo, lit *ast.CompositeLit) bool {
	sel, ok := pi.parents[lit].(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "WithStatus"
}

// passedAsData reports whether lit, or &lit, is the argument for an interface{} parameter, like the body
// of exhttp.WriteJSONResponse(w, status, body): it's serialized, and its StatusCode isn't what's sent.
func passedAsData(info *types.Info, pi *pkgInfo, lit *ast.CompositeLit) bool {
	var arg ast.Expr = lit
	if u, ok := pi.parents[lit].(*ast.UnaryExpr); ok && u.Op == token.AND {
		arg = u
	}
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

func lp007Fix(pass *analysis.Pass, pi *pkgInfo, file *ast.File, re *respErr, varName string, defaultStatus int) (reportOpt, bool) {
	// The replacement is a method call, which can't be addressed or stand in for an elided *RespError.
	if u, ok := pi.parents[re.lit].(*ast.UnaryExpr); ok && u.Op == token.AND {
		return nil, false
	}
	if _, isPtr := pass.TypesInfo.TypeOf(re.lit).(*types.Pointer); isPtr {
		return nil, false
	}
	for name := range re.fields {
		if name != "ErrCode" && name != "Err" && name != "StatusCode" {
			return nil, false
		}
	}
	mautrixName, ok := importName(file, pathMautrix)
	if !ok {
		return nil, false
	}
	var b strings.Builder
	b.WriteString(mautrixName + "." + varName)
	if e, ok := re.fields["Err"]; ok {
		b.WriteString(".WithMessage(" + nodeText(pass, e) + ")")
	}
	sends429 := re.status == nil && defaultStatus == 429 || re.statusKnown && re.statusVal == 429
	switch {
	case re.code == "M_LIMIT_EXCEEDED" && sends429 && !retriesWanted(pi, pass.TypesInfo, re.lit):
		// mautrix.MLimitExceeded is 429, which LP002 rejects.
		b.WriteString(".WithStatus(" + statusBadRequest(file) + ")")
	case re.status != nil && !(re.statusKnown && re.statusVal == int64(defaultStatus)):
		b.WriteString(".WithStatus(" + nodeText(pass, re.status) + ")")
	}
	text := b.String()
	if isNamed(pass.TypesInfo.TypeOf(re.lit), pathBridgev2, "RespError") {
		bridgeName, ok := importName(file, pathBridgev2)
		if !ok {
			return nil, false
		}
		text = bridgeName + ".RespError(" + text + ")"
	}
	return withFix("Use mautrix."+varName, analysis.TextEdit{Pos: re.lit.Pos(), End: re.lit.End(), NewText: []byte(text)}), true
}

// isPassthroughStatus reports whether e is a network status code being used as the HTTP status, through
// a conversion like int(te.Code) if there is one.
func isPassthroughStatus(pass *analysis.Pass, e ast.Expr) bool {
	info := pass.TypesInfo
	e = unparen(e)
	if call, ok := e.(*ast.CallExpr); ok {
		if tv, ok := info.Types[call.Fun]; ok && tv.IsType() && len(call.Args) == 1 {
			e = unparen(call.Args[0])
		}
	}
	return isNetworkStatusField(netOf(pass), info, e)
}

// checkRespErrCall handles mautrix.MX.WithStatus(...) chains and WrapRespErrManual (LP002, LP004).
func checkRespErrCall(pass *analysis.Pass, pi *pkgInfo, file *ast.File, call *ast.CallExpr) {
	info := pass.TypesInfo
	if isPkgFunc(calleeObj(info, call), pathBridgev2, "WrapRespErrManual") && len(call.Args) == 3 {
		code, _ := constString(info, call.Args[1])
		if v, ok := constInt(info, call.Args[2]); ok {
			if !retriesWanted(pi, info, call) {
				checkStatusArg(pass, file, call.Args[2], v, code == "M_LIMIT_EXCEEDED")
			}
		} else if isPassthroughStatus(pass, call.Args[2]) {
			report(pass, call.Args[2], LP004, "HTTP status copied from a network error code; map it to a fixed status")
		}
		return
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "WithStatus" || len(call.Args) != 1 || !isRespErrorType(info.TypeOf(sel.X)) {
		return
	}
	v, known := constInt(info, call.Args[0])
	if !known {
		if isPassthroughStatus(pass, call.Args[0]) {
			report(pass, call.Args[0], LP004, "HTTP status copied from a network error code; map it to a fixed status")
		}
		return
	}
	if retriesWanted(pi, info, call) {
		return
	}
	isLimit := false
	ast.Inspect(sel.X, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && isMautrixVar(info.Uses[id], "MLimitExceeded") {
			isLimit = true
		}
		return !isLimit
	})
	checkStatusArg(pass, file, call.Args[0], v, isLimit)
}

// checkStatusArg implements LP002 for a constant status. The autofix to 400 is only offered when the code
// is M_LIMIT_EXCEEDED, which still tells the client it was rate limited.
func checkStatusArg(pass *analysis.Pass, file *ast.File, arg ast.Expr, v int64, isLimit bool) {
	if !autoRetriedStatuses[v] {
		return
	}
	var opts []reportOpt
	if isLimit && v == 429 {
		opts = append(opts, withFix("Use 400", analysis.TextEdit{Pos: arg.Pos(), End: arg.End(), NewText: []byte(statusBadRequest(file))}))
	}
	report(pass, arg, LP002, fmt.Sprintf(lp002Fmt, v), opts...)
}

func isMautrixVar(obj types.Object, name string) bool {
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == pathMautrix && obj.Name() == name
}

// checkDefaultLimitExceeded implements LP002 for mautrix.MLimitExceeded used as a RespError without
// WithStatus, which keeps its default status of 429. Plain references (errors.Is targets) aren't reported.
func checkDefaultLimitExceeded(pass *analysis.Pass, pi *pkgInfo, file *ast.File, sel *ast.SelectorExpr) {
	if !isMautrixVar(pass.TypesInfo.Uses[sel.Sel], "MLimitExceeded") {
		return
	}
	var outer ast.Expr = sel
	methods := 0
	for {
		ps, ok := pi.parents[outer].(*ast.SelectorExpr)
		if !ok || ps.X != outer {
			break
		}
		call, ok := pi.parents[ps].(*ast.CallExpr)
		if !ok || call.Fun != ps {
			break
		}
		if ps.Sel.Name == "WithStatus" {
			return
		}
		methods++
		outer = call
	}
	converted := false
	if call, ok := pi.parents[outer].(*ast.CallExpr); ok && len(call.Args) == 1 && call.Args[0] == outer {
		if tv, ok := pass.TypesInfo.Types[call.Fun]; ok && tv.IsType() {
			converted = true
		}
	}
	if methods == 0 && !converted || retriesWanted(pi, pass.TypesInfo, outer) {
		return
	}
	report(pass, outer, LP002, "mautrix.MLimitExceeded is sent as HTTP 429 by default, which clients retry automatically; add WithStatus(400)",
		withFix("Use 400", analysis.TextEdit{Pos: outer.End(), End: outer.End(), NewText: []byte(".WithStatus(" + statusBadRequest(file) + ")")}))
}

// isFlowRejection reports whether ret is how CreateLogin rejects a flow ID it doesn't know: it's directly
// in the default clause of a switch on the flow ID, or directly in the body or else branch of an if whose
// condition uses it. The flow ID comes straight from the client, so that error should be a 4xx.
func isFlowRejection(pass *analysis.Pass, pi *pkgInfo, fd *ast.FuncDecl, ret *ast.ReturnStmt) bool {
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
	usesFlowID := func(e ast.Node) bool {
		found := false
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && pass.TypesInfo.Uses[id] == flowID {
				found = true
			}
			return !found
		})
		return found
	}
	switch parent := pi.parents[ret].(type) {
	case *ast.CaseClause:
		sw, ok := pi.parents[pi.parents[parent]].(*ast.SwitchStmt)
		return ok && parent.List == nil && sw.Tag != nil && usesFlowID(sw.Tag)
	case *ast.BlockStmt:
		ifs, ok := pi.parents[parent].(*ast.IfStmt)
		return ok && usesFlowID(ifs.Cond)
	}
	return false
}

// checkDuplicateValidation implements LP008.
func checkDuplicateValidation(pass *analysis.Pass, pi *pkgInfo, fd *ast.FuncDecl) {
	patterns := loginFieldPatterns(pass)
	if len(patterns) == 0 {
		return
	}
	info := pass.TypesInfo
	ef := newErrFlow(pass, pi, ConfigFor(pass))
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
				pattern, found = regexpPattern(info, ef, sel.X)
			}
		}
		if found && patterns[pattern] {
			report(pass, call, LP008, "this check duplicates the Pattern on the login field; drop it and let step validation handle the input")
		}
		return true
	})
}

func recvType(obj types.Object) types.Type {
	f, ok := obj.(*types.Func)
	if !ok {
		return nil
	}
	sig := f.Type().(*types.Signature)
	if sig.Recv() == nil {
		return nil
	}
	return sig.Recv().Type()
}

func regexpPattern(info *types.Info, ef *errFlow, e ast.Expr) (string, bool) {
	e = unparen(e)
	switch x := e.(type) {
	case *ast.CallExpr:
		if isPkgFunc(calleeObj(info, x), "regexp", "MustCompile") {
			return stringArg(info, x, 0)
		}
	case *ast.Ident, *ast.SelectorExpr:
		var id *ast.Ident
		if s, ok := x.(*ast.SelectorExpr); ok {
			id = s.Sel
		} else {
			id = x.(*ast.Ident)
		}
		if v, ok := info.Uses[id].(*types.Var); ok && v.Pkg() == ef.pi.pass.Pkg && v.Parent() == v.Pkg().Scope() {
			if init := ef.pkgVarInit(v); init != nil {
				return regexpPattern(info, ef, init)
			}
		}
	}
	return "", false
}

func loginFieldPatterns(pass *analysis.Pass) map[string]bool {
	out := map[string]bool{}
	for _, f := range pass.Files {
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			t := pass.TypesInfo.TypeOf(lit)
			if !isNamed(t, pathBridgev2, "LoginInputDataField") && !isNamed(t, pathBridgev2, "LoginCookieField") {
				return true
			}
			for _, elt := range lit.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Pattern" {
						if s, ok := constString(pass.TypesInfo, kv.Value); ok && s != "" {
							out[s] = true
						} else if call, ok := unparen(kv.Value).(*ast.CallExpr); ok {
							if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "String" {
								ef := newErrFlow(pass, infoFor(pass), ConfigFor(pass))
								if s, ok := regexpPattern(pass.TypesInfo, ef, sel.X); ok {
									out[s] = true
								}
							}
						}
					}
				}
			}
			return true
		})
	}
	return out
}

// retriesWanted reports whether the RespError expression e is in a direct media Download, or part of a
// method chain that calls WithCanRetry(true). Media fetches are safe to retry, and WithCanRetry(true)
// marks a deliberate retry (e.g. direct media waiting on a phone), not a provisioning failure.
func retriesWanted(pi *pkgInfo, info *types.Info, e ast.Expr) bool {
	inFunc := false
	for p := pi.parents[e]; p != nil; p = pi.parents[p] {
		if fd, ok := p.(*ast.FuncDecl); ok {
			if pi.scopes[fd]&ScopeDirectMedia != 0 {
				return true
			}
			inFunc = true
			break
		}
	}
	if !inFunc && usedOnlyInDirectMedia(pi, info, e) {
		return true
	}
	isCanRetry := func(call *ast.CallExpr, sel *ast.SelectorExpr) bool {
		return sel.Sel.Name == "WithCanRetry" && len(call.Args) == 1 && isTrue(info, call.Args[0])
	}
	var outer ast.Expr = e
	for {
		ps, ok := pi.parents[outer].(*ast.SelectorExpr)
		if !ok || ps.X != outer {
			break
		}
		call, ok := pi.parents[ps].(*ast.CallExpr)
		if !ok || call.Fun != ps {
			break
		}
		if isCanRetry(call, ps) {
			return true
		}
		outer = call
	}
	for cur := e; ; {
		call, ok := unparen(cur).(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		if isCanRetry(call, sel) {
			return true
		}
		cur = sel.X
	}
}

func isTrue(info *types.Info, e ast.Expr) bool {
	if e == nil {
		return false
	}
	tv, ok := info.Types[e]
	return ok && tv.Value != nil && tv.Value.Kind() == constant.Bool && constant.BoolVal(tv.Value)
}

// usedOnlyInDirectMedia reports whether e initialises a package-level variable that only direct media
// functions use, like a shared "not ready" error that Download returns.
func usedOnlyInDirectMedia(pi *pkgInfo, info *types.Info, e ast.Expr) bool {
	var spec *ast.ValueSpec
	for p := pi.parents[e]; p != nil && spec == nil; p = pi.parents[p] {
		switch x := p.(type) {
		case *ast.ValueSpec:
			spec = x
		case *ast.FuncLit, *ast.FuncDecl:
			return false
		}
	}
	if spec == nil {
		return false
	}
	objs := map[types.Object]bool{}
	for _, n := range spec.Names {
		if obj, ok := info.Defs[n].(*types.Var); ok && obj.Parent() == obj.Pkg().Scope() {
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
		fd := enclosingFuncDecl(pi, id)
		if fd == nil || pi.scopes[fd]&ScopeDirectMedia == 0 {
			return false
		}
	}
	return used
}

func enclosingFuncDecl(pi *pkgInfo, n ast.Node) *ast.FuncDecl {
	for p := pi.parents[n]; p != nil; p = pi.parents[p] {
		if fd, ok := p.(*ast.FuncDecl); ok {
			return fd
		}
	}
	return nil
}
