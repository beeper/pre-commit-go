package rules

import (
	"fmt"
	"go/ast"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
)

var DMAnalyzer = &analysis.Analyzer{
	Name: "dm",
	Doc:  "direct media rules (DM001-DM002): Download must map upstream failures to RespErrors, since the media proxy sends any other error as 404",
	Run:  checks(runDM),

	Requires: []*analysis.Analyzer{ErrAnalyzer},
}

func runDM(pass *analysis.Pass, pi *pkgInfo, cfg *Config) {
	ef := errFlowFor(pass, readMedia)
	if !pi.isBridge {
		return
	}
	proxied := "the media proxy sends it as 404, so clients treat the media as gone"
	if !ef.transportMapped {
		proxied = "the pinned mautrix (before v0.32.0) sends every error that isn't a mautrix.RespError as 404, transport errors included, so clients treat the media as gone"
	}
	for _, fd := range pi.funcsWithScope(ScopeDirectMedia) {
		idx := errorResultIndex(funcType(pass.TypesInfo, fd))
		if idx < 0 {
			continue
		}
		ef.returnedErrors(fd, idx, func(ret ast.Node, o errOrigin) {
			switch {
			case o.kind == errRaw || o.kind == errConstructed && o.hasCallee():
				report(pass, ret, DM001, fmt.Sprintf("Download returns %s, and %s; map upstream failures to a mautrix.RespError with a matching status", describeOrigin(pass.Fset, o), proxied))
			case o.kind == errUnrecognised:
				proxy := "the media proxy"
				if o.calleePkgName() == "bridgev2" {
					proxy = "the pinned mautrix (before v0.32.0)"
				}
				report(pass, ret, DM001, fmt.Sprintf("Download returns %s, which %s doesn't recognise as a RespError, so it sends it as 404; return a mautrix.RespError value", describeOrigin(pass.Fset, o), proxy))
			case o.kind == errConstructed && o.formatsStatus:
				report(pass, ret, DM002, fmt.Sprintf("Download returns %s built from an upstream status, which the media proxy sends as 404 whatever the status was; return a mautrix.RespError with a matching status", describeOrigin(pass.Fset, o)))
			}
		})
	}
}

// httpHelpers are the functions and Client methods of net/http that build a request and send it.
var httpHelpers = []string{"Get", "Head", "Post", "PostForm"}

// isHTTPClientCall matches a request sent through an HTTP client: Get, Head, Post and PostForm, as
// functions or Client methods, and Client.Do, in net/http or a fork like fhttp. Every error they return
// is a *url.Error, which exhttp.IsNetworkError recognises.
func isHTTPClientCall(f *types.Func) bool {
	if f.Name() != "Do" && !slices.Contains(httpHelpers, f.Name()) {
		return false
	}
	if f.Pkg() == nil || !isHTTPPackage(f.Pkg()) {
		return false
	}
	sig := f.Type().(*types.Signature)
	if sig.Recv() == nil {
		return f.Name() != "Do"
	}
	return isConcreteMethod(f) && recvTypeName(sig) == "Client"
}

// isHTTPPackage reports whether pkg is net/http or a fork of it, with Request and Response types that
// have net/http's fields.
func isHTTPPackage(pkg *types.Package) bool {
	if pkg.Path() == "net/http" {
		return true
	}
	req, _ := pkg.Scope().Lookup("Request").(*types.TypeName)
	resp, _ := pkg.Scope().Lookup("Response").(*types.TypeName)
	return req != nil && resp != nil && isHTTPStruct(req.Type(), "Request") && isHTTPStruct(resp.Type(), "Response")
}

// libErrorType returns the type of t when it's a network library's own error type, like a typed HTTP
// status error: one declared in a network library that isn't a bridge package or the standard library.
func (ef *errFlow) libErrorType(t types.Type) *types.TypeName {
	if !ef.directMedia || !isErrorType(t) || isRespErrorType(t) {
		return nil
	}
	named := namedType(t)
	if named == nil || named.Obj().Pkg() == nil {
		return nil
	}
	pkg := named.Obj().Pkg()
	if notFollowed(pkg.Path()) || ef.isBridgePkg(pkg) || !ef.net.pkgReaches(pkg) {
		return nil
	}
	return named.Obj()
}

func (ef *errFlow) isBridgePkg(pkg *types.Package) bool {
	if pkg == ef.pi.pass.Pkg {
		return ef.pi.isBridge
	}
	for _, imp := range pkg.Imports() {
		if imp.Path() == pathBridgev2 {
			return true
		}
	}
	return false
}

// rulesOutLibType reports whether cond turning out as want means the error v isn't the library error type
// the function checked it for: errors.As(v, &target) was false, the ok of `target, ok := v.(T)` or
// errors.AsType[T](v) was, or a type switch on v took a case other than the one that lists the type.
// What's left is what the author chose to pass on.
func (ef *errFlow) rulesOutLibType(fr *frame, cond ast.Node, want bool, v *types.Var) bool {
	if cc, ok := cond.(*ast.CaseClause); ok {
		sw, ok := ef.pi.parents[ef.pi.parents[cc]].(*ast.TypeSwitchStmt)
		switch {
		case !ok || !ef.typeSwitchOn(sw, v):
			return false
		case ef.listsLibType(cc):
			return !want
		}
		return want && slices.ContainsFunc(sw.Body.List, func(s ast.Stmt) bool { return ef.listsLibType(s.(*ast.CaseClause)) })
	}
	e, ok := cond.(ast.Expr)
	if !ok || want {
		return false
	}
	isLib := func(t types.Type) bool { return t != nil && ef.libErrorType(t) != nil }
	if call, ok := e.(*ast.CallExpr); ok && isPkgFunc(calleeObj(ef.info, call), "errors", "As") && len(call.Args) == 2 {
		ptr, isPtr := ef.info.TypeOf(call.Args[1]).(*types.Pointer)
		return isPtr && usedObj(ef.info, call.Args[0]) == v && isLib(ptr.Elem())
	}
	// The ok of a check made on the value v has now.
	okVar, isVar := usedObj(ef.info, e).(*types.Var)
	if !isVar || isPkgVar(okVar) || identOf(e) == nil {
		return false
	}
	srcs, _ := ef.fo.held(fr, okVar, e, nil)
	if len(srcs) != 1 || srcs[0].idx != 1 || !ef.sameValue(fr, v, srcs[0].node, e) {
		return false
	}
	check := srcs[0].multi
	if srcs[0].call != nil {
		check = srcs[0].call
	}
	switch check := unparen(check).(type) {
	case *ast.TypeAssertExpr:
		return check.Type != nil && usedObj(ef.info, check.X) == v && isLib(ef.info.TypeOf(check.Type))
	case *ast.CallExpr:
		ie, isIndex := check.Fun.(*ast.IndexExpr)
		return isIndex && isPkgFunc(calleeObj(ef.info, check), "errors", "AsType") && len(check.Args) == 1 &&
			usedObj(ef.info, check.Args[0]) == v && isLib(ef.info.TypeOf(ie.Index))
	}
	return false
}

// sameValue reports whether v holds the same value at a and b: the same assignments reach both.
func (ef *errFlow) sameValue(fr *frame, v *types.Var, a, b ast.Node) bool {
	ff := ef.pi.flow(fr.fn)
	if ff == nil || a == nil {
		return false
	}
	nodes := func(n ast.Node) (out []ast.Node, entry, ok bool) {
		at, ok := ff.pointOf(n)
		if !ok {
			return nil, false, false
		}
		defs, entry := ff.reaching(v, at)
		for _, d := range defs {
			out = append(out, d.node)
		}
		return out, entry, true
	}
	na, ea, oka := nodes(a)
	nb, eb, okb := nodes(b)
	return oka && okb && ea == eb && len(na) == len(nb) && !slices.ContainsFunc(na, func(n ast.Node) bool { return !slices.Contains(nb, n) })
}

// typeSwitchOn reports whether sw switches on v's type: `switch v.(type)` or `switch x := v.(type)`.
func (ef *errFlow) typeSwitchOn(sw *ast.TypeSwitchStmt, v types.Object) bool {
	var x ast.Expr
	switch a := sw.Assign.(type) {
	case *ast.ExprStmt:
		x = a.X
	case *ast.AssignStmt:
		if len(a.Rhs) == 1 {
			x = a.Rhs[0]
		}
	}
	ta, ok := unparen(x).(*ast.TypeAssertExpr)
	if !ok {
		return false
	}
	id, ok := unparen(ta.X).(*ast.Ident)
	return ok && ef.info.Uses[id] == v
}

func (ef *errFlow) listsLibType(cc *ast.CaseClause) bool {
	for _, e := range cc.List {
		if t := ef.info.TypeOf(e); t != nil && ef.libErrorType(t) != nil {
			return true
		}
	}
	return false
}
