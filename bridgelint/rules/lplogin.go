package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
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
	checkCredentialFields(pass, pi)
	if sf := newStartFlow(pass, pi); sf != nil {
		sf.check()
	}
	notFound, kind := newNotFoundFlow(pi), newKindFlow(pi)
	for _, fd := range pi.declsInOrder() {
		if pi.scopes[fd]&ScopeLogin != 0 {
			checkLoginErrors(pass, pi, fd, notFound, kind)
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

func lp009Fix(pass *analysis.Pass, pi *pkgInfo, file *ast.File, re *respErr, varName string) (reportOpt, bool) {
	if !re.rewritable(pi, pass.TypesInfo) || !isNamed(pass.TypesInfo.TypeOf(re.lit), pathBridgev2, "RespError") {
		return nil, false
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
		fields := litFields(lit)
		typ, _ = constString(info, fields["Type"])
		_, hasDomain = fields["AutofillDomain"]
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

// checkLoginErrors implements LP011 and LP012 for the errors a login method returns.
func checkLoginErrors(pass *analysis.Pass, pi *pkgInfo, fd *ast.FuncDecl, notFound, kind *respFlow) {
	idx := errorResultIndex(funcType(pass.TypesInfo, fd))
	if idx < 0 {
		return
	}
	depth := ConfigFor(pass).HelperDepth
	fr := &respFrame{fn: fd}
	values, _ := notFound.returnedValues(fd, idx)
	for _, value := range values {
		// bridgev2 answers a login ID it doesn't know with 404, so clients read a 404 from a login step as
		// the login being gone.
		if origins, all := notFound.findReturned(fr, value, idx, depth); all {
			report(pass, value, LP011, fmt.Sprintf("%s can return a 404 RespError%s, which clients read as the login having expired; re-issue the step for a fixable mistake, or use another 4xx", fd.Name.Name, builtElsewhere(pass, origins[0], value, " (from %s)", origins[0])))
		}
		if kind == nil || isTestFile(pass, fd) {
			continue
		}
		origins, _ := kind.findReturned(fr, value, idx, depth)
		for _, origin := range origins {
			if kind.reported[origin] {
				continue
			}
			kind.reported[origin] = true
			report(pass, origin, LP012, fmt.Sprintf("RespError returned from login method %s%s has no LoginErrorKind; set it in the literal or chain WithLoginErrorKind(mautrix.LoginErrorKind...) so clients and analytics can tell what caused the failure", fd.Name.Name, builtElsewhere(pass, origin, value, " at %s", value)))
		}
	}
}

// builtElsewhere formats the position of shown into format when origin, the expression that builds a
// returned value, isn't part of the value itself, so a report on one says where the other is.
func builtElsewhere(pass *analysis.Pass, origin, value ast.Node, format string, shown ast.Node) string {
	if origin.Pos() >= value.Pos() && origin.End() <= value.End() {
		return ""
	}
	return fmt.Sprintf(format, shortPos(pass.Fset, shown))
}

// respFlow follows an error a login method returns back to the RespErrors it can be: through package-level
// and local variables, the first %w operand of fmt.Errorf (the one clients get), WrapRespErr, a RespError's
// With...() calls and same-package helpers up to helper_depth, with their parameters bound to the call's
// arguments, so each branch of a mapper is judged on its own.
type respFlow struct {
	pi   *pkgInfo
	info *types.Info
	// judge decides a RespError from the expression that builds it: the node to report, or decided when
	// it's fine. A value built somewhere else is followed there when judge decides nothing.
	judge func(c *respErr) (bad ast.Node, decided bool)
	// settles is the With method that decides what judge looks at whatever it's called on. An assignment
	// of a variable to itself through other methods, like v = v.WithMessage(...), keeps what v had.
	settles    string
	visiting   map[types.Object]bool
	visitingFn map[*ast.FuncDecl]bool
	reported   map[ast.Node]bool
}

// respFrame is a function being followed, with the arguments its parameters were called with.
type respFrame struct {
	fn     *ast.FuncDecl
	args   map[*types.Var]ast.Expr
	caller *respFrame
}

func newRespFlow(pi *pkgInfo, settles string, judge func(c *respErr) (ast.Node, bool)) *respFlow {
	return &respFlow{
		pi:         pi,
		info:       pi.pass.TypesInfo,
		judge:      judge,
		settles:    settles,
		visiting:   map[types.Object]bool{},
		visitingFn: map[*ast.FuncDecl]bool{},
		reported:   map[ast.Node]bool{},
	}
}

// newNotFoundFlow finds RespErrors sent as 404. A status set explicitly decides it either way, and so
// does the default of a value built here.
func newNotFoundFlow(pi *pkgInfo) *respFlow {
	return newRespFlow(pi, "WithStatus", func(c *respErr) (ast.Node, bool) {
		if c.status == nil && !c.built() {
			return nil, false
		}
		if c.statusKnown && c.statusVal == 404 {
			return c.node, true
		}
		return nil, true
	})
}

// newKindFlow finds RespErrors built without a login error kind. It returns nil when the pinned mautrix
// has no LoginErrorKind, or when the package sets the field outside a literal, where whether a value ends
// up tagged depends on the order of statements.
func newKindFlow(pi *pkgInfo) *respFlow {
	pass := pi.pass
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
	setsKind := false
	for _, f := range pass.Files {
		ast.Inspect(f, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok {
				for _, lhs := range as.Lhs {
					if sel, ok := unparen(lhs).(*ast.SelectorExpr); ok && sel.Sel.Name == "LoginErrorKind" && isRespErrorType(pass.TypesInfo.TypeOf(sel.X)) {
						setsKind = true
					}
				}
			}
			return !setsKind
		})
	}
	if setsKind {
		return nil
	}
	// bridgev2's own errors are tagged, or left untagged, by the framework: they aren't built here.
	return newRespFlow(pi, "WithLoginErrorKind", func(c *respErr) (ast.Node, bool) {
		switch {
		case c.hasKind():
			return nil, true
		case c.built():
			return c.root, true
		}
		return nil, false
	})
}

// returnedValues returns the expressions fn returns as result idx, and what deferred closures assign to
// it. When a deferred closure replaces every non-nil error (unconditionally, or under only an
// `err != nil` check), the return statements aren't followed. complete is unset when a return statement
// has no values to follow.
func (rf *respFlow) returnedValues(fn *ast.FuncDecl, idx int) (values []ast.Expr, complete bool) {
	sig := funcType(rf.info, fn)
	if sig == nil || idx >= sig.Results().Len() {
		return nil, false
	}
	named := sig.Results().At(idx)
	isNamed := func(e ast.Expr) bool {
		id := identOf(e)
		return id != nil && rf.info.Uses[id] == named
	}
	replaced := false
	deferredAssigns(rf.info, fn.Body, named, func(value ast.Expr, path []ast.Node) {
		if value != nil {
			values = append(values, value)
		}
		if rf.replacesEveryError(path, isNamed) {
			replaced = true
		}
	})
	if replaced {
		return values, true
	}
	complete = true
	inspectFunc(fn.Body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		switch {
		case !ok:
		case len(ret.Results) == sig.Results().Len():
			values = append(values, ret.Results[idx])
		case len(ret.Results) == 1:
			values = append(values, ret.Results[0])
		default:
			complete = false
		}
		return true
	})
	return values, complete
}

// replacesEveryError reports whether the last node of path, from the body of a deferred closure, runs for
// every non-nil error: it's only nested in blocks and in the body of `if err != nil`.
func (rf *respFlow) replacesEveryError(path []ast.Node, isNamed func(ast.Expr) bool) bool {
	for i, n := range path[:len(path)-1] {
		switch x := n.(type) {
		case *ast.BlockStmt:
		case *ast.IfStmt:
			cond, ok := unparen(x.Cond).(*ast.BinaryExpr)
			if x.Init != nil || !ok || cond.Op != token.NEQ || path[i+1] != x.Body {
				return false
			}
			if !(isNamed(cond.X) && isNilIdent(rf.info, cond.Y) || isNamed(cond.Y) && isNilIdent(rf.info, cond.X)) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// findReturned is find for a value returned as result idx, which may be a call returning every result.
func (rf *respFlow) findReturned(fr *respFrame, value ast.Expr, idx, depth int) ([]ast.Node, bool) {
	if call, ok := unparen(value).(*ast.CallExpr); ok {
		if tuple, ok := rf.info.TypeOf(call).(*types.Tuple); ok && idx < tuple.Len() {
			return rf.findResult(fr, call, idx, depth)
		}
	}
	return rf.find(fr, value, depth)
}

// find returns the RespErrors e may have been built from that judge reports, and whether every value e
// can hold is one of them.
func (rf *respFlow) find(fr *respFrame, e ast.Expr, depth int) ([]ast.Node, bool) {
	c := parseRespErr(rf.info, e, nil)
	if bad, decided := rf.judge(c); bad != nil {
		return []ast.Node{bad}, true
	} else if decided {
		return nil, false
	}
	var id *ast.Ident
	switch x := c.root.(type) {
	case *ast.CallExpr:
		if isPkgFunc(calleeObj(rf.info, x), "fmt", "Errorf") && len(x.Args) > 0 {
			// errors.As finds the first wrapped error, in argument order, so a later one is only what's sent
			// when the first isn't a RespError, which can't be told here.
			format, _ := constString(rf.info, x.Args[0])
			if operands := wrapVerbArgs(format); len(operands) > 0 && slices.Min(operands)+1 < len(x.Args) {
				return rf.find(fr, x.Args[slices.Min(operands)+1], depth)
			}
			return nil, false
		}
		if sig, ok := rf.info.TypeOf(x.Fun).(*types.Signature); ok && sig.Results().Len() > 0 {
			return rf.findResult(fr, x, sig.Results().Len()-1, depth)
		}
		return nil, false
	case *ast.Ident:
		id = x
	case *ast.SelectorExpr:
		id = x.Sel
	}
	v, ok := rf.info.Uses[id].(*types.Var)
	if !ok || v.Pkg() != rf.pi.pass.Pkg || v.IsField() || rf.visiting[v] {
		return nil, false
	}
	rf.visiting[v] = true
	defer delete(rf.visiting, v)
	if v.Parent() == v.Pkg().Scope() {
		if pv := rf.pi.pkgVar(v); pv.init != nil && !pv.changed {
			return rf.find(nil, pv.init, depth)
		}
		return nil, false
	}
	if fr == nil {
		return nil, false
	}
	return rf.findLocal(fr, v, depth)
}

// findLocal follows every value assigned to the local variable v, including in closures, and the argument
// it was called with when it's a parameter that's never assigned. Nothing is found when v can change in a
// way that isn't an assignment of a value: through its address, in a range clause, or in an assignment
// that uses v itself, other than through RespError methods that leave judge's answer as it was.
func (rf *respFlow) findLocal(fr *respFrame, v *types.Var, depth int) ([]ast.Node, bool) {
	use := scanVar(rf.info, fr.fn.Body, v)
	if use.addressed || use.ranged {
		return nil, false
	}
	usesV := func(e ast.Expr) bool { return usesObj(rf.info, e, v) }
	keeps := func(e ast.Expr) bool {
		c := parseRespErr(rf.info, e, nil)
		_, settled := c.methods[rf.settles]
		id, isIdent := c.root.(*ast.Ident)
		return isIdent && rf.info.Uses[id] == v && c.inner == e && !settled
	}
	var nodes []ast.Node
	values, all := 0, true
	add := func(found []ast.Node, every bool) {
		nodes = append(nodes, found...)
		values++
		all = all && every
	}
	for _, a := range use.assigns {
		value, call := a.value()
		switch {
		case !a.plain:
			return nil, false
		case value != nil && keeps(unparen(value)):
		case value != nil && usesV(value), call != nil && usesV(call), value == nil && call == nil && len(a.rhs) > 0:
			return nil, false
		case value != nil && !isNilIdent(rf.info, value):
			add(rf.find(fr, value, depth))
		case call != nil:
			add(rf.findResult(fr, call, a.idx, depth))
		}
	}
	if arg, isParam := fr.args[v]; isParam {
		if values > 0 {
			return nil, false
		}
		return rf.find(fr.caller, arg, depth)
	}
	return nodes, all && values > 0
}

// findResult follows every value a same-package function returns as result idx, with its parameters
// bound to the call's arguments.
func (rf *respFlow) findResult(fr *respFrame, call *ast.CallExpr, idx, depth int) ([]ast.Node, bool) {
	callee := rf.pi.declOf(call)
	if callee == nil || depth <= 0 || rf.visitingFn[callee] {
		return nil, false
	}
	sig := funcType(rf.info, callee)
	if sig == nil || idx >= sig.Results().Len() {
		return nil, false
	}
	if rt := sig.Results().At(idx).Type(); !isErrorInterface(rt) && !isRespErrorType(rt) {
		return nil, false
	}
	rf.visitingFn[callee] = true
	defer delete(rf.visitingFn, callee)
	inner := &respFrame{fn: callee, args: map[*types.Var]ast.Expr{}, caller: fr}
	if !sig.Variadic() && sig.Params().Len() == len(call.Args) {
		for i := 0; i < sig.Params().Len(); i++ {
			inner.args[sig.Params().At(i)] = call.Args[i]
		}
	}
	values, all := rf.returnedValues(callee, idx)
	var nodes []ast.Node
	found := 0
	for _, value := range values {
		if isNilIdent(rf.info, value) {
			continue
		}
		origins, every := rf.findReturned(inner, value, idx, depth-1)
		nodes = append(nodes, origins...)
		found++
		all = all && every
	}
	return nodes, all && found > 0
}
