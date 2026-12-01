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
	for _, fd := range pi.declsInOrder() {
		if pi.scopes[fd]&ScopeLogin != 0 {
			checkLoginNotFound(pass, pi, fd)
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
	sig := funcType(nf.info, callee)
	if sig == nil || idx >= sig.Results().Len() {
		return nil
	}
	rt := sig.Results().At(idx).Type()
	if !isErrorInterface(rt) && !isRespErrorType(rt) {
		return nil
	}
	nf.visitingFn[callee] = true
	defer delete(nf.visitingFn, callee)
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
		if id, ok := unparen(ret.Results[idx]).(*ast.Ident); ok && nf.info.Uses[id] == types.Universe.Lookup("nil") {
			return true
		}
		n404 := nf.find(callee, ret.Results[idx], depth-1)
		if n404 == nil {
			all = false
			return false
		}
		if found == nil {
			found = n404
		}
		return true
	})
	if !all {
		return nil
	}
	return found
}

// findLocal follows a local variable that's assigned exactly once.
func (nf *notFoundFlow) findLocal(fn *ast.FuncDecl, v *types.Var, depth int) ast.Node {
	if fn == nil {
		return nil
	}
	isV := func(e ast.Expr) bool {
		id, ok := unparen(e).(*ast.Ident)
		return ok && (nf.info.Uses[id] == v || nf.info.Defs[id] == v)
	}
	assignments := 0
	var found ast.Node
	check := func(lhs []ast.Expr, rhs []ast.Expr) {
		for i, l := range lhs {
			if !isV(l) {
				continue
			}
			assignments++
			switch {
			case len(lhs) == len(rhs):
				found = nf.find(fn, rhs[i], depth)
			case len(rhs) == 1:
				if call, ok := unparen(rhs[0]).(*ast.CallExpr); ok {
					if callee := nf.pi.declOf(call); callee != nil {
						found = nf.findResult(callee, i, depth)
					}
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
		return nil
	}
	return found
}
