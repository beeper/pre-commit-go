package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// sharedLoginErrors maps the code suffixes of bridgev2's shared login errors to their variables. Clients
// and analytics match the shared codes, so a bridge's own copy of one isn't recognised.
var sharedLoginErrors = []struct{ suffix, varName string }{
	{".LOGIN_CANCELLED", "ErrLoginCancelled"},
	{".LOGIN_TIMED_OUT", "ErrLoginTimedOut"},
	{".LOGIN_DISCONNECTED", "ErrLoginDisconnected"},
}

func runLPLogin(pass *analysis.Pass, pi *pkgInfo) {
	info := pass.TypesInfo
	checkCredentialFields(pass, pi)
	for _, f := range pass.Files {
		if isTestFile(pass, f) {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if isRespErrorType(info.TypeOf(x)) {
					checkSharedLoginErrLit(pass, pi, f, x)
				}
			case *ast.CallExpr:
				if isPkgFunc(calleeObj(info, x), pathBridgev2, "WrapRespErrManual") && len(x.Args) == 3 {
					if code, ok := constString(info, x.Args[1]); ok {
						if varName, ok := sharedLoginErrorFor(pi, code); ok {
							report(pass, x.Args[1], LP009, lp009Msg(code, varName))
						}
					}
				}
			}
			return true
		})
	}
	if sf := newStartFlow(pass, pi); sf != nil {
		sf.check()
	}
	kf := newKindFlow(pass, pi)
	for _, fd := range pi.declsInOrder() {
		if pi.scopes[fd]&ScopeLogin != 0 {
			checkLoginNotFound(pass, pi, fd)
			if kf != nil {
				kf.check(fd)
			}
		}
	}
}

func sharedLoginErrorFor(pi *pkgInfo, code string) (string, bool) {
	if pi.bridgev2 == nil || pi.pass.Pkg.Path() == pathBridgev2 {
		return "", false
	}
	for _, s := range sharedLoginErrors {
		if strings.HasSuffix(code, s.suffix) && pi.bridgev2.Scope().Lookup(s.varName) != nil {
			return s.varName, true
		}
	}
	return "", false
}

func lp009Msg(code, varName string) string {
	return fmt.Sprintf("%s is a bridge-specific copy of a shared login error that clients won't recognise; use bridgev2.%s.WithMessage(...)", code, varName)
}

// checkSharedLoginErrLit implements LP009 for RespError literals.
func checkSharedLoginErrLit(pass *analysis.Pass, pi *pkgInfo, file *ast.File, lit *ast.CompositeLit) {
	re := parseRespErrLit(pass.TypesInfo, lit)
	if !re.codeKnown {
		return
	}
	varName, ok := sharedLoginErrorFor(pi, re.code)
	if !ok {
		return
	}
	var opts []reportOpt
	if fix, ok := lp009Fix(pass, pi, file, re, varName); ok {
		opts = append(opts, fix)
	}
	report(pass, lit, LP009, lp009Msg(re.code, varName), opts...)
}

func lp009Fix(pass *analysis.Pass, pi *pkgInfo, file *ast.File, re *respErr, varName string) (reportOpt, bool) {
	if u, ok := pi.parents[re.lit].(*ast.UnaryExpr); ok && u.Op == token.AND {
		return nil, false
	}
	if !isNamed(pass.TypesInfo.TypeOf(re.lit), pathBridgev2, "RespError") {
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
	bridgeName, ok := importName(file, pathBridgev2)
	if !ok {
		return nil, false
	}
	text := bridgeName + "." + varName
	if e, ok := re.fields["Err"]; ok {
		if msg, ok := constString(pass.TypesInfo, e); !ok || strings.Contains(msg, "%") {
			return nil, false
		}
		text += ".WithMessage(" + nodeText(pass, e) + ")"
	}
	return withFix("Use bridgev2."+varName, analysis.TextEdit{Pos: re.lit.Pos(), End: re.lit.End(), NewText: []byte(text)}), true
}

var identifierFieldTypes = map[string]bool{"username": true, "email": true, "phone_number": true}

// checkCredentialFields implements LP010 for a step whose fields include an identifier and a password,
// the pair password managers fill. Password fields on their own are often PINs, tokens or backup codes.
// Steps that ask for a server (a URL, domain or select field), and packages that ask for one anywhere,
// log in to a server the user picks, so there's no fixed domain to set. Packages that assign
// AutofillDomain outside a literal are assumed to set it on every field.
func checkCredentialFields(pass *analysis.Pass, pi *pkgInfo) {
	if pi.bridgev2 == nil {
		return
	}
	fieldType, ok := pi.bridgev2.Scope().Lookup("LoginInputDataField").(*types.TypeName)
	if !ok {
		return
	}
	if obj, _, _ := types.LookupFieldOrMethod(fieldType.Type(), false, pi.bridgev2, "AutofillDomain"); obj == nil {
		return
	}
	info := pass.TypesInfo
	isField := func(e ast.Expr) bool {
		t := info.TypeOf(e)
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		return isNamed(t, pathBridgev2, "LoginInputDataField")
	}
	fieldInfo := func(lit *ast.CompositeLit) (typ string, hasDomain bool) {
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch key.Name {
			case "Type":
				typ, _ = constString(info, kv.Value)
			case "AutofillDomain":
				hasDomain = true
			}
		}
		return typ, hasDomain
	}
	var steps [][]*ast.CompositeLit
	skip := false
	for _, f := range pass.Files {
		if isTestFile(pass, f) {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if isField(x) {
					if typ, _ := fieldInfo(x); typ == "url" || typ == "domain" {
						skip = true
					}
					return true
				}
				slice, ok := info.TypeOf(x).(*types.Slice)
				if !ok || !isNamed(slice.Elem(), pathBridgev2, "LoginInputDataField") {
					return true
				}
				var fields []*ast.CompositeLit
				for _, elt := range x.Elts {
					if lit, ok := unparen(elt).(*ast.CompositeLit); ok {
						fields = append(fields, lit)
					}
				}
				steps = append(steps, fields)
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if sel, ok := unparen(lhs).(*ast.SelectorExpr); ok && sel.Sel.Name == "AutofillDomain" && isField(sel.X) {
						skip = true
					}
				}
			}
			return true
		})
	}
	if skip {
		return
	}
	for _, fields := range steps {
		hasIdentifier, hasPassword, hasServer := false, false, false
		for _, lit := range fields {
			typ, _ := fieldInfo(lit)
			switch {
			case identifierFieldTypes[typ]:
				hasIdentifier = true
			case typ == "password":
				hasPassword = true
			case typ == "url" || typ == "domain" || typ == "select":
				hasServer = true
			}
		}
		if !hasIdentifier || !hasPassword || hasServer {
			continue
		}
		for _, lit := range fields {
			typ, hasDomain := fieldInfo(lit)
			if hasDomain || !identifierFieldTypes[typ] && typ != "password" {
				continue
			}
			report(pass, lit, LP010, fmt.Sprintf("%s login field without AutofillDomain; password managers tie it to the client's own domain and offer the user's Beeper credentials. Set AutofillDomain to the network's web domain", typ))
		}
	}
}

// checkLoginNotFound implements LP011: bridgev2 answers a login ID it doesn't know with 404, so clients
// read a 404 from a login step as the login being gone.
func checkLoginNotFound(pass *analysis.Pass, pi *pkgInfo, fd *ast.FuncDecl) {
	sig := funcType(pass.TypesInfo, fd)
	idx := errorResultIndex(sig)
	if idx < 0 {
		return
	}
	nf := &notFoundFlow{pi: pi, info: pass.TypesInfo, visiting: map[types.Object]bool{}, visitingFn: map[*ast.FuncDecl]bool{}, depth: ConfigFor(pass).HelperDepth}
	inspectFunc(fd.Body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(ret.Results) != sig.Results().Len() {
			return true
		}
		origin := nf.find(fd, ret.Results[idx], nf.depth)
		if origin == nil {
			return true
		}
		where := ""
		if origin.Pos() < ret.Pos() || origin.End() > ret.End() {
			where = " (from " + shortPos(pass.Fset, origin) + ")"
		}
		report(pass, ret.Results[idx], LP011, fmt.Sprintf("%s can return a 404 RespError%s, which clients read as the login having expired; re-issue the step for a fixable mistake, or use another 4xx", fd.Name.Name, where))
		return true
	})
}

type notFoundFlow struct {
	pi         *pkgInfo
	info       *types.Info
	visiting   map[types.Object]bool
	visitingFn map[*ast.FuncDecl]bool
	depth      int
}

// find returns the expression that makes e a RespError sent as 404, if any of the values e can have is
// one. fn is the function e is in, for following local variables.
func (nf *notFoundFlow) find(fn *ast.FuncDecl, e ast.Expr, depth int) ast.Node {
	info := nf.info
	e = unparen(e)
	switch x := e.(type) {
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return nf.find(fn, x.X, depth)
		}
	case *ast.CompositeLit:
		if isRespErrorType(info.TypeOf(x)) {
			re := parseRespErrLit(info, x)
			if re.statusKnown && re.statusVal == 404 {
				return x
			}
		}
	case *ast.CallExpr:
		return nf.findCall(fn, x, depth)
	case *ast.Ident, *ast.SelectorExpr:
		var id *ast.Ident
		if sel, ok := x.(*ast.SelectorExpr); ok {
			id = sel.Sel
		} else {
			id = x.(*ast.Ident)
		}
		v, ok := info.Uses[id].(*types.Var)
		if !ok || v.Pkg() == nil || nf.visiting[v] {
			return nil
		}
		if v.Pkg().Path() == pathMautrix && v.Parent() == v.Pkg().Scope() {
			for _, sc := range standardCodes {
				if sc.name == v.Name() && sc.status == 404 {
					return x
				}
			}
			return nil
		}
		if v.Pkg() != nf.pi.pass.Pkg {
			return nil
		}
		nf.visiting[v] = true
		defer delete(nf.visiting, v)
		if v.Parent() == v.Pkg().Scope() {
			ef := &errFlow{pi: nf.pi, info: info}
			if init := ef.pkgVarInit(v); init != nil {
				return nf.find(nil, init, depth)
			}
			return nil
		}
		return nf.findLocal(fn, v, depth)
	}
	return nil
}

func (nf *notFoundFlow) findCall(fn *ast.FuncDecl, call *ast.CallExpr, depth int) ast.Node {
	info := nf.info
	if tv, ok := info.Types[call.Fun]; ok && tv.IsType() {
		if len(call.Args) == 1 {
			return nf.find(fn, call.Args[0], depth)
		}
		return nil
	}
	obj := calleeObj(info, call)
	switch {
	case isPkgFunc(obj, pathBridgev2, "WrapRespErr") && len(call.Args) == 2:
		return nf.find(fn, call.Args[1], depth)
	case isPkgFunc(obj, pathBridgev2, "WrapRespErrManual") && len(call.Args) == 3:
		if v, ok := constInt(info, call.Args[2]); ok && v == 404 {
			return call
		}
		return nil
	case isPkgFunc(obj, "fmt", "Errorf") && len(call.Args) > 0:
		format, ok := constString(info, call.Args[0])
		if !ok {
			return nil
		}
		for _, i := range wrapVerbArgs(format) {
			if i+1 < len(call.Args) {
				if n := nf.find(fn, call.Args[i+1], depth); n != nil {
					return n
				}
			}
		}
		return nil
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isRespErrorType(info.TypeOf(sel.X)) && isRespErrorType(info.TypeOf(call)) {
		if sel.Sel.Name == "WithStatus" {
			if v, ok := constInt(info, call.Args[0]); ok && v == 404 {
				return call
			}
			return nil
		}
		return nf.find(fn, sel.X, depth)
	}
	callee := nf.pi.declOf(call)
	if callee == nil {
		return nil
	}
	sig := funcType(info, callee)
	if sig == nil || sig.Results().Len() == 0 {
		return nil
	}
	return nf.findResult(callee, sig.Results().Len()-1, depth)
}

// findResult reports whether every non-nil value a same-package function returns as result idx is a 404.
// A mapper that returns 404 for one upstream condition and something else otherwise isn't reported: the
// condition may not be reachable from the login step.
func (nf *notFoundFlow) findResult(callee *ast.FuncDecl, idx, depth int) ast.Node {
	if depth <= 0 || nf.visitingFn[callee] {
		return nil
	}
	nf.visitingFn[callee] = true
	defer delete(nf.visitingFn, callee)
	return everyReturn(nf.info, callee, idx, func(e ast.Expr) ast.Node { return nf.find(callee, e, depth-1) })
}

func (nf *notFoundFlow) findLocal(fn *ast.FuncDecl, v *types.Var, depth int) ast.Node {
	value, call, idx := singleAssignment(nf.info, fn, v)
	switch {
	case value != nil:
		return nf.find(fn, value, depth)
	case call != nil:
		if callee := nf.pi.declOf(call); callee != nil {
			return nf.findResult(callee, idx, depth)
		}
	}
	return nil
}

// kindFlow implements LP012: it follows the values a login method returns to the RespErrors they were
// built from, and reports the ones built without a login error kind.
type kindFlow struct {
	pass       *analysis.Pass
	pi         *pkgInfo
	info       *types.Info
	visiting   map[types.Object]bool
	visitingFn map[*ast.FuncDecl]bool
	depth      int
	reassigned map[*types.Var]bool
	reported   map[ast.Node]bool
}

// kindFrame is a function being followed, with the arguments its parameters were called with.
type kindFrame struct {
	fn     *ast.FuncDecl
	args   map[*types.Var]ast.Expr
	caller *kindFrame
}

// newKindFlow returns nil when the pinned mautrix has no LoginErrorKind, or when the package sets the
// field outside a literal, where whether a value ends up tagged depends on the order of statements.
func newKindFlow(pass *analysis.Pass, pi *pkgInfo) *kindFlow {
	if pi.bridgev2 == nil || pass.Pkg.Path() == pathBridgev2 {
		return nil
	}
	reType, ok := pi.bridgev2.Scope().Lookup("RespError").(*types.TypeName)
	if !ok {
		return nil
	}
	if obj, _, _ := types.LookupFieldOrMethod(reType.Type(), false, pi.bridgev2, "LoginErrorKind"); obj == nil {
		return nil
	}
	kf := &kindFlow{
		pass:       pass,
		pi:         pi,
		info:       pass.TypesInfo,
		visiting:   map[types.Object]bool{},
		visitingFn: map[*ast.FuncDecl]bool{},
		depth:      ConfigFor(pass).HelperDepth,
		reassigned: map[*types.Var]bool{},
		reported:   map[ast.Node]bool{},
	}
	setsKind := false
	for _, f := range pass.Files {
		ast.Inspect(f, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, lhs := range as.Lhs {
				switch l := unparen(lhs).(type) {
				case *ast.SelectorExpr:
					if l.Sel.Name == "LoginErrorKind" && isRespErrorType(kf.info.TypeOf(l.X)) {
						setsKind = true
					}
				case *ast.Ident:
					if v, ok := kf.info.Uses[l].(*types.Var); ok && v.Parent() == pass.Pkg.Scope() {
						kf.reassigned[v] = true
					}
				}
			}
			return true
		})
	}
	if setsKind {
		return nil
	}
	return kf
}

func (kf *kindFlow) check(fd *ast.FuncDecl) {
	idx := errorResultIndex(funcType(kf.info, fd))
	if idx < 0 || isTestFile(kf.pass, fd) {
		return
	}
	fr := &kindFrame{fn: fd}
	for _, value := range kf.returnedValues(fd, idx) {
		for _, origin := range kf.findReturned(fr, value, idx, kf.depth) {
			if kf.reported[origin] {
				continue
			}
			kf.reported[origin] = true
			where := ""
			if origin.Pos() < value.Pos() || origin.End() > value.End() {
				where = " at " + shortPos(kf.pass.Fset, value)
			}
			report(kf.pass, origin, LP012, fmt.Sprintf("RespError returned from login method %s%s has no LoginErrorKind; set it in the literal or chain WithLoginErrorKind(mautrix.LoginErrorKind...) so clients and analytics can tell what caused the failure", fd.Name.Name, where))
		}
	}
}

// returnedValues returns the expressions fn returns as result idx, and what deferred closures assign to
// it. When a deferred closure replaces every non-nil error (unconditionally, or under only an
// `err != nil` check), the return statements aren't followed.
func (kf *kindFlow) returnedValues(fn *ast.FuncDecl, idx int) []ast.Expr {
	sig := funcType(kf.info, fn)
	if sig == nil || idx >= sig.Results().Len() {
		return nil
	}
	named := sig.Results().At(idx)
	isNamed := func(e ast.Expr) bool {
		id, ok := unparen(e).(*ast.Ident)
		return ok && named.Name() != "" && kf.info.Uses[id] == named
	}
	var values []ast.Expr
	replaced := false
	inspectFunc(fn.Body, func(n ast.Node) bool {
		d, ok := n.(*ast.DeferStmt)
		if !ok {
			return true
		}
		lit, ok := d.Call.Fun.(*ast.FuncLit)
		if !ok {
			return true
		}
		var stack []ast.Node
		ast.Inspect(lit.Body, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for i, lhs := range as.Lhs {
				if !isNamed(lhs) {
					continue
				}
				if len(as.Lhs) == len(as.Rhs) {
					values = append(values, as.Rhs[i])
				}
				if kf.replacesEveryError(stack, isNamed) {
					replaced = true
				}
			}
			return true
		})
		return true
	})
	if replaced {
		return values
	}
	inspectFunc(fn.Body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		switch {
		case !ok:
		case len(ret.Results) == sig.Results().Len():
			values = append(values, ret.Results[idx])
		case len(ret.Results) == 1:
			values = append(values, ret.Results[0])
		}
		return true
	})
	return values
}

// replacesEveryError reports whether the last node of path, from the body of a deferred closure, runs for
// every non-nil error: it's only nested in blocks and in the body of `if err != nil`.
func (kf *kindFlow) replacesEveryError(path []ast.Node, isNamed func(ast.Expr) bool) bool {
	for i, n := range path[:len(path)-1] {
		switch x := n.(type) {
		case *ast.BlockStmt:
		case *ast.IfStmt:
			cond, ok := unparen(x.Cond).(*ast.BinaryExpr)
			if x.Init != nil || !ok || cond.Op != token.NEQ || path[i+1] != x.Body {
				return false
			}
			isNil := func(e ast.Expr) bool {
				id, ok := unparen(e).(*ast.Ident)
				return ok && kf.info.Uses[id] == types.Universe.Lookup("nil")
			}
			if !(isNamed(cond.X) && isNil(cond.Y) || isNamed(cond.Y) && isNil(cond.X)) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// findReturned is find for a value returned as result idx, which may be a call returning every result.
func (kf *kindFlow) findReturned(fr *kindFrame, value ast.Expr, idx, depth int) []ast.Node {
	if call, ok := unparen(value).(*ast.CallExpr); ok {
		if tuple, ok := kf.info.TypeOf(call).(*types.Tuple); ok && idx < tuple.Len() {
			return kf.findResult(fr, call, idx, depth)
		}
	}
	return kf.find(fr, value, depth)
}

// find returns the expressions e may have been built from that are RespErrors without a login error
// kind.
func (kf *kindFlow) find(fr *kindFrame, e ast.Expr, depth int) []ast.Node {
	info := kf.info
	e = unparen(e)
	switch x := e.(type) {
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return kf.find(fr, x.X, depth)
		}
	case *ast.CompositeLit:
		if isRespErrorType(info.TypeOf(x)) {
			if _, ok := parseRespErrLit(info, x).fields["LoginErrorKind"]; !ok {
				return []ast.Node{x}
			}
		}
	case *ast.CallExpr:
		return kf.findCall(fr, x, depth)
	case *ast.Ident, *ast.SelectorExpr:
		var id *ast.Ident
		if sel, ok := x.(*ast.SelectorExpr); ok {
			id = sel.Sel
		} else {
			id = x.(*ast.Ident)
		}
		v, ok := info.Uses[id].(*types.Var)
		if !ok || v.Pkg() == nil || v.IsField() || kf.visiting[v] {
			return nil
		}
		if v.Pkg().Path() == pathMautrix && v.Parent() == v.Pkg().Scope() {
			if isRespErrorType(v.Type()) {
				return []ast.Node{x}
			}
			return nil
		}
		// bridgev2's own errors are tagged, or left untagged, by the framework.
		if v.Pkg() != kf.pass.Pkg {
			return nil
		}
		kf.visiting[v] = true
		defer delete(kf.visiting, v)
		if v.Parent() == v.Pkg().Scope() {
			if kf.reassigned[v] {
				return nil
			}
			ef := &errFlow{pi: kf.pi, info: info}
			if init := ef.pkgVarInit(v); init != nil {
				return kf.find(nil, init, depth)
			}
			return nil
		}
		if fr == nil {
			return nil
		}
		values, calls, ok := localValues(info, fr.fn, v)
		if !ok {
			return nil
		}
		if arg, isParam := fr.args[v]; isParam {
			if len(values) > 0 || len(calls) > 0 {
				return nil
			}
			return kf.find(fr.caller, arg, depth)
		}
		var out []ast.Node
		for _, value := range values {
			out = append(out, kf.find(fr, value, depth)...)
		}
		for _, c := range calls {
			out = append(out, kf.findResult(fr, c.call, c.idx, depth)...)
		}
		return out
	}
	return nil
}

func (kf *kindFlow) findCall(fr *kindFrame, call *ast.CallExpr, depth int) []ast.Node {
	info := kf.info
	if tv, ok := info.Types[call.Fun]; ok && tv.IsType() {
		if len(call.Args) == 1 {
			return kf.find(fr, call.Args[0], depth)
		}
		return nil
	}
	obj := calleeObj(info, call)
	switch {
	case isPkgFunc(obj, pathBridgev2, "WrapRespErr") && len(call.Args) == 2:
		return kf.find(fr, call.Args[1], depth)
	case isPkgFunc(obj, pathBridgev2, "WrapRespErrManual"):
		return []ast.Node{call}
	case isPkgFunc(obj, "fmt", "Errorf") && len(call.Args) > 0:
		// errors.As finds the first wrapped error, in argument order, so a later one is only what's sent
		// when the first isn't a RespError, which can't be told here.
		format, ok := constString(info, call.Args[0])
		if !ok {
			return nil
		}
		first := -1
		for _, i := range wrapVerbArgs(format) {
			if i+1 < len(call.Args) && (first < 0 || i < first) {
				first = i
			}
		}
		if first < 0 {
			return nil
		}
		return kf.find(fr, call.Args[first+1], depth)
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isRespErrorType(info.TypeOf(sel.X)) && isRespErrorType(info.TypeOf(call)) {
		if sel.Sel.Name == "WithLoginErrorKind" {
			return nil
		}
		return kf.find(fr, sel.X, depth)
	}
	sig, ok := info.TypeOf(call.Fun).(*types.Signature)
	if !ok || sig.Results().Len() == 0 {
		return nil
	}
	return kf.findResult(fr, call, sig.Results().Len()-1, depth)
}

// findResult follows every value a same-package function returns as result idx, with its parameters
// bound to the call's arguments.
func (kf *kindFlow) findResult(fr *kindFrame, call *ast.CallExpr, idx, depth int) []ast.Node {
	callee := kf.pi.declOf(call)
	if callee == nil || depth <= 0 || kf.visitingFn[callee] {
		return nil
	}
	sig := funcType(kf.info, callee)
	if sig == nil || idx >= sig.Results().Len() {
		return nil
	}
	if rt := sig.Results().At(idx).Type(); !isErrorInterface(rt) && !isRespErrorType(rt) {
		return nil
	}
	kf.visitingFn[callee] = true
	defer delete(kf.visitingFn, callee)
	inner := &kindFrame{fn: callee, args: map[*types.Var]ast.Expr{}, caller: fr}
	if !sig.Variadic() && sig.Params().Len() == len(call.Args) {
		for i := 0; i < sig.Params().Len(); i++ {
			inner.args[sig.Params().At(i)] = call.Args[i]
		}
	}
	var out []ast.Node
	for _, value := range kf.returnedValues(callee, idx) {
		out = append(out, kf.findReturned(inner, value, idx, depth-1)...)
	}
	return out
}

type resultOf struct {
	call *ast.CallExpr
	idx  int
}

// localValues returns every value assigned to the local variable v in fn, including in closures. It
// returns false when v can change in a way that isn't an assignment of a value: through its address, in
// a range clause, or in an assignment that uses v itself, like v = v.WithLoginErrorKind(...), other than
// a chain of RespError methods that keep the kind.
func localValues(info *types.Info, fn *ast.FuncDecl, v *types.Var) (values []ast.Expr, calls []resultOf, ok bool) {
	if fn == nil || fn.Body == nil {
		return nil, nil, false
	}
	isV := func(e ast.Expr) bool {
		id, ok := unparen(e).(*ast.Ident)
		return ok && (info.Uses[id] == v || info.Defs[id] == v)
	}
	usesV := func(e ast.Expr) bool {
		found := false
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && info.Uses[id] == v {
				found = true
			}
			return !found
		})
		return found
	}
	// v = v.WithMessage(...) keeps whatever kind v already had.
	keepsKind := func(e ast.Expr) bool {
		for {
			call, ok := unparen(e).(*ast.CallExpr)
			if !ok {
				return isV(e)
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name == "WithLoginErrorKind" || !isRespErrorType(info.TypeOf(sel.X)) || !isRespErrorType(info.TypeOf(call)) {
				return false
			}
			e = sel.X
		}
	}
	ok = true
	check := func(lhs, rhs []ast.Expr) {
		for i, l := range lhs {
			if !isV(l) {
				continue
			}
			switch {
			case len(lhs) == len(rhs):
				if keepsKind(rhs[i]) {
					continue
				}
				if usesV(rhs[i]) {
					ok = false
				}
				values = append(values, rhs[i])
			case len(rhs) == 1:
				c, isCall := unparen(rhs[0]).(*ast.CallExpr)
				if !isCall || usesV(c) {
					ok = false
					continue
				}
				calls = append(calls, resultOf{c, i})
			case len(rhs) != 0:
				ok = false
			}
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
				for _, l := range x.Lhs {
					if isV(l) {
						ok = false
					}
				}
				return true
			}
			check(x.Lhs, x.Rhs)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(x.Names))
			for i, name := range x.Names {
				lhs[i] = name
			}
			check(lhs, x.Values)
		case *ast.RangeStmt:
			if x.Key != nil && isV(x.Key) || x.Value != nil && isV(x.Value) {
				ok = false
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND && isV(x.X) {
				ok = false
			}
		}
		return true
	})
	return values, calls, ok
}

// everyReturn returns the first node match finds in result idx of callee's returns, provided it finds one
// in every return that isn't nil.
func everyReturn(info *types.Info, callee *ast.FuncDecl, idx int, match func(ast.Expr) ast.Node) ast.Node {
	sig := funcType(info, callee)
	if sig == nil || idx >= sig.Results().Len() {
		return nil
	}
	rt := sig.Results().At(idx).Type()
	if !isErrorInterface(rt) && !isRespErrorType(rt) {
		return nil
	}
	var found ast.Node
	all := true
	inspectFunc(callee.Body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || !all {
			return all
		}
		if len(ret.Results) != sig.Results().Len() {
			all = false
			return false
		}
		if id, ok := unparen(ret.Results[idx]).(*ast.Ident); ok && info.Uses[id] == types.Universe.Lookup("nil") {
			return true
		}
		m := match(ret.Results[idx])
		if m == nil {
			all = false
			return false
		}
		if found == nil {
			found = m
		}
		return true
	})
	if !all {
		return nil
	}
	return found
}

// singleAssignment returns the value of a local variable that's assigned exactly once in fn: the assigned
// expression, or the call and result index when it's one of several results.
func singleAssignment(info *types.Info, fn *ast.FuncDecl, v *types.Var) (value ast.Expr, call *ast.CallExpr, idx int) {
	if fn == nil {
		return nil, nil, 0
	}
	isV := func(e ast.Expr) bool {
		id, ok := unparen(e).(*ast.Ident)
		return ok && (info.Uses[id] == v || info.Defs[id] == v)
	}
	assignments := 0
	check := func(lhs []ast.Expr, rhs []ast.Expr) {
		for i, l := range lhs {
			if !isV(l) {
				continue
			}
			assignments++
			value, call = nil, nil
			switch {
			case len(lhs) == len(rhs):
				value = rhs[i]
			case len(rhs) == 1:
				if c, ok := unparen(rhs[0]).(*ast.CallExpr); ok {
					call, idx = c, i
				}
			}
		}
	}
	inspectFunc(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			check(x.Lhs, x.Rhs)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(x.Names))
			for i, name := range x.Names {
				lhs[i] = name
			}
			check(lhs, x.Values)
		case *ast.UnaryExpr:
			if x.Op == token.AND && isV(x.X) {
				assignments++
			}
		}
		return true
	})
	if assignments != 1 {
		return nil, nil, 0
	}
	return value, call, idx
}
