package rules

import (
	"cmp"
	"fmt"
	"go/ast"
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
	isField := func(t types.Type) bool { return isNamed(t, pathBridgev2, "LoginInputDataField") }
	fieldInfo := func(lit *ast.CompositeLit) (typ string, hasDomain bool) {
		fields := litFields(lit)
		typ, _ = constString(info, fields["Type"])
		_, hasDomain = fields["AutofillDomain"]
		return typ, hasDomain
	}
	var steps [][]*ast.CompositeLit
	skip := false
	inspectFiles(pass, func(n ast.Node) bool {
		x, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if isField(info.TypeOf(x)) {
			if typ, _ := fieldInfo(x); typ == "url" || typ == "domain" {
				skip = true
			}
			return true
		}
		if slice, ok := info.TypeOf(x).(*types.Slice); ok && isField(slice.Elem()) {
			var fields []*ast.CompositeLit
			for _, elt := range x.Elts {
				if lit, ok := unparen(elt).(*ast.CompositeLit); ok {
					fields = append(fields, lit)
				}
			}
			steps = append(steps, fields)
		}
		return true
	})
	for _, f := range pass.Files {
		skip = skip || !isTestFile(pass, f) && assignsField(info, f, "AutofillDomain", isField)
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
	fr := pi.frame(fd, ConfigFor(pass).HelperDepth)
	srcs, _ := notFound.fo.results(fr, idx, notFound.isNil)
	for _, s := range srcs {
		value := cmp.Or[ast.Node](s.expr, exprOrNil(s.call), s.node)
		if ret, ok := s.node.(*ast.ReturnStmt); ok && len(ret.Results) == 0 {
			value = ret
		}
		// bridgev2 answers a login ID it doesn't know with 404, so clients read a 404 from a login step as
		// the login being gone.
		if origins, all := notFound.ofSource(s); all {
			report(pass, value, LP011, fmt.Sprintf("%s can return a 404 RespError%s, which clients read as the login having expired; re-issue the step for a fixable mistake, or use another 4xx", fd.Name.Name, builtElsewhere(pass, origins[0], value, " (from %s)", origins[0])))
		}
		if kind == nil || isTestFile(pass, fd) {
			continue
		}
		origins, _ := kind.ofSource(s)
		for _, origin := range origins {
			if kind.reported[origin] {
				continue
			}
			kind.reported[origin] = true
			report(pass, origin, LP012, fmt.Sprintf("RespError returned from login method %s%s has no LoginErrorKind; set it in the literal or chain WithLoginErrorKind(mautrix.LoginErrorKind...) so clients and analytics can tell what caused the failure", fd.Name.Name, builtElsewhere(pass, origin, value, " at %s", value)))
		}
	}
}

func exprOrNil(call *ast.CallExpr) ast.Node {
	if call == nil {
		return nil
	}
	return call
}

// builtElsewhere formats the position of shown into format when origin, the expression that builds a
// returned value, isn't part of the value itself, so a report on one says where the other is.
func builtElsewhere(pass *analysis.Pass, origin, value ast.Node, format string, shown ast.Node) string {
	if origin.Pos() >= value.Pos() && origin.End() <= value.End() {
		return ""
	}
	return fmt.Sprintf(format, shortPos(pass.Fset, shown))
}

// respFlow follows an error a login method returns back to the RespErrors it can be: through the
// assignments that reach it, the first %w operand of fmt.Errorf (the one clients get), WrapRespErr, a
// RespError's With...() calls and same-package helpers up to helper_depth, with their parameters bound to
// the call's arguments, so each branch of a mapper is judged on its own.
type respFlow struct {
	pi   *pkgInfo
	info *types.Info
	fo   *follower
	// judge decides a RespError from the expression that builds it: the node to report, or decided when
	// it's fine. A value built somewhere else is followed there when judge decides nothing.
	judge    func(c *respErr) (bad ast.Node, decided bool)
	reported map[ast.Node]bool
}

func newRespFlow(pi *pkgInfo, judge func(c *respErr) (ast.Node, bool)) *respFlow {
	return &respFlow{pi: pi, info: pi.pass.TypesInfo, fo: newFollower(pi).withArgs(), judge: judge, reported: map[ast.Node]bool{}}
}

// newNotFoundFlow finds RespErrors sent as 404. A status set explicitly decides it either way, and so
// does the default of a value built here.
func newNotFoundFlow(pi *pkgInfo) *respFlow {
	return newRespFlow(pi, func(c *respErr) (ast.Node, bool) {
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
	if slices.ContainsFunc(pass.Files, func(f *ast.File) bool { return assignsField(pass.TypesInfo, f, "LoginErrorKind", isRespErrorType) }) {
		return nil
	}
	// bridgev2's own errors are tagged, or left untagged, by the framework: they aren't built here.
	return newRespFlow(pi, func(c *respErr) (ast.Node, bool) {
		switch {
		case c.hasKind():
			return nil, true
		case c.built():
			return c.root, true
		}
		return nil, false
	})
}

// ofSource returns the RespErrors one of a value's sources can be that judge reports, and whether
// everything it can be is one of them.
func (rf *respFlow) ofSource(s source) ([]ast.Node, bool) {
	if s.unknown || s.settled || s.zero {
		return nil, false
	}
	done, ok := rf.fo.once(s)
	if !ok {
		return nil, false
	}
	defer done()
	if s.call != nil {
		return rf.findResult(s.fr, s.call, s.idx)
	}
	return rf.find(s.fr, s.expr)
}

// every is ofSource for all of a value's sources. The ones that are nil aren't errors to judge.
func (rf *respFlow) every(srcs []source) ([]ast.Node, bool) {
	var nodes []ast.Node
	found, all := 0, true
	for _, s := range srcs {
		if s.zero || s.settled || s.expr != nil && isNilIdent(rf.info, s.expr) {
			continue
		}
		origins, every := rf.ofSource(s)
		nodes = append(nodes, origins...)
		found++
		all = all && every
	}
	return nodes, all && found > 0
}

func (rf *respFlow) isNil(v *types.Var) flowAtom {
	return func(cond ast.Node, want bool) bool { return isNilTest(rf.info, cond, v, want) }
}

// find returns the RespErrors e may have been built from that judge reports, and whether every value e
// can hold is one of them.
func (rf *respFlow) find(fr *frame, e ast.Expr) ([]ast.Node, bool) {
	c := parseRespErr(rf.info, e, nil)
	if bad, decided := rf.judge(c); bad != nil {
		return []ast.Node{bad}, true
	} else if decided {
		return nil, false
	}
	if call, ok := c.root.(*ast.CallExpr); ok {
		if isPkgFunc(calleeObj(rf.info, call), "fmt", "Errorf") && len(call.Args) > 0 {
			// errors.As finds the first wrapped error, in argument order, so a later one is only what's sent
			// when the first isn't a RespError, which can't be told here.
			format, _ := constString(rf.info, call.Args[0])
			if operands := wrapVerbArgs(format); len(operands) > 0 && slices.Min(operands)+1 < len(call.Args) {
				return rf.find(fr, call.Args[slices.Min(operands)+1])
			}
			return nil, false
		}
		if sig, ok := rf.info.TypeOf(call.Fun).(*types.Signature); ok && sig.Results().Len() > 0 {
			return rf.findResult(fr, call, sig.Results().Len()-1)
		}
		return nil, false
	}
	v, ok := usedObj(rf.info, c.root).(*types.Var)
	if !ok || v.Pkg() != rf.pi.pass.Pkg || v.IsField() {
		return nil, false
	}
	if isPkgVar(v) {
		if pv := rf.pi.pkgVar(v); pv.init != nil && !pv.changed {
			return rf.find(rf.pi.frame(nil, fr.depth), pv.init)
		}
		return nil, false
	}
	// A variable whose address is taken can change in ways that aren't assignments of a value.
	srcs, addressed := rf.fo.held(fr, v, c.root, rf.isNil(v))
	if addressed {
		return nil, false
	}
	return rf.every(srcs)
}

// findResult follows every value a same-package function returns as result idx.
func (rf *respFlow) findResult(fr *frame, call *ast.CallExpr, idx int) ([]ast.Node, bool) {
	inner, leave := rf.fo.enter(fr, call)
	if inner == nil {
		return nil, false
	}
	defer leave()
	sig := funcType(rf.info, inner.fn)
	if sig == nil || idx >= sig.Results().Len() {
		return nil, false
	}
	if rt := sig.Results().At(idx).Type(); !isErrorInterface(rt) && !isRespErrorType(rt) {
		return nil, false
	}
	srcs, complete := rf.fo.results(inner, idx, rf.isNil)
	nodes, all := rf.every(srcs)
	return nodes, all && complete
}
