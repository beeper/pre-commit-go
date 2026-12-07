package rules

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"sort"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/typeutil"
)

const (
	pathMautrix    = "maunium.net/go/mautrix"
	pathBridgev2   = "maunium.net/go/mautrix/bridgev2"
	pathStatus     = "maunium.net/go/mautrix/bridgev2/status"
	pathEvent      = "maunium.net/go/mautrix/event"
	pathMediaproxy = "maunium.net/go/mautrix/mediaproxy"
	pathZerolog    = "github.com/rs/zerolog"
)

type Scope uint8

const (
	ScopeMatrixHandler Scope = 1 << iota
	ScopeLogin
	ScopeProvisioning
	ScopeLifecycle
	ScopeDirectMedia
)

var provisioningMethods = map[string]bool{
	"ResolveIdentifier":   true,
	"CreateGroup":         true,
	"CreateChatWithGhost": true,
	"SearchUsers":         true,
	"GetContactList":      true,
	// Only called from the provisioning API, which returns the error as an HTTP response.
	"HandleMatrixViewLimitedMedia": true,
}

var lifecycleMethods = map[string]bool{
	"Connect":      true,
	"Disconnect":   true,
	"LogoutRemote": true,
}

// pkgInfo is shared by every analyzer that runs on the same package.
type pkgInfo struct {
	pass     *analysis.Pass
	bridgev2 *types.Package
	isBridge bool
	decls    map[*types.Func]*ast.FuncDecl
	scopes   map[*ast.FuncDecl]Scope
	parents  map[ast.Node]ast.Node

	pkgVarsOnce sync.Once
	pkgVars     map[types.Object]pkgVar
	flows       sync.Map // *ast.BlockStmt -> *funcFlow
}

var pkgInfos sync.Map // *types.Package -> *pkgInfo

func infoFor(pass *analysis.Pass) *pkgInfo {
	return loadOrBuild(&pkgInfos, pass.Pkg, func() *pkgInfo { return buildInfo(pass) })
}

func loadOrBuild[T any](m *sync.Map, key any, build func() T) T {
	if v, ok := m.Load(key); ok {
		return v.(T)
	}
	v, _ := m.LoadOrStore(key, build())
	return v.(T)
}

func buildInfo(pass *analysis.Pass) *pkgInfo {
	pi := &pkgInfo{
		pass:    pass,
		decls:   map[*types.Func]*ast.FuncDecl{},
		scopes:  map[*ast.FuncDecl]Scope{},
		parents: map[ast.Node]ast.Node{},
	}
	pi.bridgev2 = importOf(pass.Pkg, pathBridgev2)
	pi.isBridge = pi.bridgev2 != nil
	for _, f := range pass.Files {
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if len(stack) > 0 {
				pi.parents[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			return true
		})
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if obj, ok := pass.TypesInfo.Defs[fd.Name].(*types.Func); ok {
				pi.decls[obj] = fd
			}
		}
	}
	if pi.isBridge {
		pi.classify()
	}
	return pi
}

func importOf(pkg *types.Package, path string) *types.Package {
	for _, imp := range pkg.Imports() {
		if imp.Path() == path {
			return imp
		}
	}
	return nil
}

// isBridgePkg reports whether pkg is a bridge package: one that imports bridgev2.
func isBridgePkg(pkg *types.Package) bool {
	return importOf(pkg, pathBridgev2) != nil
}

func ifaceIn(pkg *types.Package, name string) *types.Interface {
	if pkg == nil {
		return nil
	}
	tn, ok := pkg.Scope().Lookup(name).(*types.TypeName)
	if !ok {
		return nil
	}
	iface, _ := tn.Type().Underlying().(*types.Interface)
	return iface
}

func implements(t types.Type, iface *types.Interface) bool {
	if iface == nil || t == nil {
		return false
	}
	if types.Implements(t, iface) {
		return true
	}
	if _, isPtr := t.(*types.Pointer); !isPtr {
		return types.Implements(types.NewPointer(t), iface)
	}
	return false
}

func (pi *pkgInfo) classify() {
	networkAPI := ifaceIn(pi.bridgev2, "NetworkAPI")
	networkConnector := ifaceIn(pi.bridgev2, "NetworkConnector")
	loginProcess := ifaceIn(pi.bridgev2, "LoginProcess")
	directMediable := ifaceIn(pi.bridgev2, "DirectMediableNetwork")
	loginMethods := map[string]bool{}
	for _, name := range pi.bridgev2.Scope().Names() {
		if !strings.HasPrefix(name, "LoginProcess") {
			continue
		}
		if iface := ifaceIn(pi.bridgev2, name); iface != nil {
			for i := 0; i < iface.NumMethods(); i++ {
				loginMethods[iface.Method(i).Name()] = true
			}
		}
	}
	for obj, fd := range pi.decls {
		recv := recvType(obj)
		if recv == nil {
			continue
		}
		name := obj.Name()
		var scope Scope
		if implements(recv, networkAPI) {
			if provisioningMethods[name] {
				scope |= ScopeProvisioning
			} else if strings.HasPrefix(name, "HandleMatrix") || strings.HasPrefix(name, "PreHandleMatrix") {
				scope |= ScopeMatrixHandler
			}
			if lifecycleMethods[name] {
				scope |= ScopeLifecycle
			}
		}
		if implements(recv, loginProcess) && loginMethods[name] {
			scope |= ScopeLogin
		}
		if implements(recv, networkConnector) && name == "CreateLogin" {
			scope |= ScopeLogin
		}
		if implements(recv, directMediable) && name == "Download" {
			scope |= ScopeDirectMedia
		}
		if scope != 0 {
			pi.scopes[fd] = scope
		}
	}
}

func (pi *pkgInfo) declOf(call *ast.CallExpr) *ast.FuncDecl {
	fn, ok := typeutil.Callee(pi.pass.TypesInfo, call).(*types.Func)
	if !ok {
		return nil
	}
	return pi.decls[fn.Origin()]
}

// declsInOrder returns the package's function declarations in source order, for rules that report only
// the first of several matches.
func (pi *pkgInfo) declsInOrder() []*ast.FuncDecl {
	out := make([]*ast.FuncDecl, 0, len(pi.decls))
	for _, fd := range pi.decls {
		out = append(out, fd)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pos() < out[j].Pos() })
	return out
}

func (pi *pkgInfo) funcsWithScope(s Scope) []*ast.FuncDecl {
	var out []*ast.FuncDecl
	for fd, scope := range pi.scopes {
		if scope&s != 0 {
			out = append(out, fd)
		}
	}
	return out
}

// enclosingFunc returns the innermost FuncDecl or FuncLit containing n.
func (pi *pkgInfo) enclosingFunc(n ast.Node) ast.Node {
	lit, decl := enclosing[*ast.FuncLit](pi, n), enclosing[*ast.FuncDecl](pi, n)
	if lit != nil {
		return lit
	}
	if decl != nil {
		return decl
	}
	return nil
}

// enclosing returns the innermost node of type T that n is inside, or the zero value.
func enclosing[T ast.Node](pi *pkgInfo, n ast.Node) T {
	for p := pi.parents[n]; p != nil; p = pi.parents[p] {
		if t, ok := p.(T); ok {
			return t
		}
	}
	var none T
	return none
}

func isPkgFunc(fn types.Object, path string, names ...string) bool {
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != path {
		return false
	}
	if len(names) == 0 {
		return true
	}
	for _, name := range names {
		if fn.Name() == name {
			return true
		}
	}
	return false
}

func calleeObj(info *types.Info, call *ast.CallExpr) types.Object {
	return typeutil.Callee(info, call)
}

func recvType(obj types.Object) types.Type {
	if f, ok := obj.(*types.Func); ok {
		if recv := f.Type().(*types.Signature).Recv(); recv != nil {
			return recv.Type()
		}
	}
	return nil
}

func recvTypeName(f *types.Func) string {
	if named := namedType(recvType(f)); named != nil {
		return named.Obj().Name()
	}
	return ""
}

// conversionArg returns the operand of a type conversion like int(x).
func conversionArg(info *types.Info, call *ast.CallExpr) (ast.Expr, bool) {
	if tv, ok := info.Types[call.Fun]; ok && tv.IsType() && len(call.Args) == 1 {
		return call.Args[0], true
	}
	return nil, false
}

func hasParam(sig *types.Signature, match func(types.Type) bool) bool {
	for p := range sig.Params().Variables() {
		if match(p.Type()) {
			return true
		}
	}
	return false
}

func isContext(t types.Type) bool {
	return isNamed(t, "context", "Context")
}

// namedType returns the named type t is, or points to, and nil for any other type.
func namedType(t types.Type) *types.Named {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if t == nil {
		return nil
	}
	n, _ := types.Unalias(t).(*types.Named)
	return n
}

func isNamed(t types.Type, path, name string) bool {
	n := namedType(t)
	return n != nil && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == path && n.Obj().Name() == name
}

// httpStructFields are fields that net/http's Request and Response have and an API's own type with the
// same name usually doesn't.
var httpStructFields = map[string][]string{
	"Request":  {"Method", "URL", "Header", "Body", "GetBody"},
	"Response": {"Status", "StatusCode", "Header", "Body"},
}

// isHTTPStruct reports whether t, after dropping a pointer, is a struct called name with the fields of
// net/http's type of that name. The package isn't checked: net/http forks like fhttp declare their own
// Request and Response.
func isHTTPStruct(t types.Type, name string) bool {
	named := namedType(t)
	if named == nil || named.Obj().Name() != name {
		return false
	}
	st, ok := named.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	have := map[string]bool{}
	for i := 0; i < st.NumFields(); i++ {
		have[st.Field(i).Name()] = true
	}
	for _, field := range httpStructFields[name] {
		if !have[field] {
			return false
		}
	}
	return true
}

var errorType = types.Universe.Lookup("error").Type().Underlying().(*types.Interface)

func isErrorType(t types.Type) bool {
	return t != nil && types.Implements(t, errorType)
}

func isErrorInterface(t types.Type) bool {
	return t != nil && types.Identical(t, types.Universe.Lookup("error").Type())
}

func constString(info *types.Info, e ast.Expr) (string, bool) {
	return stringVal(info.Types[e].Value)
}

func stringVal(v constant.Value) (string, bool) {
	if v == nil || v.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(v), true
}

func isConstString(info *types.Info, e ast.Expr, want string) bool {
	s, ok := constString(info, e)
	return ok && s == want
}

func constBool(info *types.Info, e ast.Expr) (value, ok bool) {
	v := info.Types[e].Value
	if v == nil || v.Kind() != constant.Bool {
		return false, false
	}
	return constant.BoolVal(v), true
}

func constInt(info *types.Info, e ast.Expr) (int64, bool) {
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil {
		return 0, false
	}
	v, exact := constant.Int64Val(constant.ToInt(tv.Value))
	return v, exact
}

func unparen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

func isTestFile(pass *analysis.Pass, n ast.Node) bool {
	return strings.HasSuffix(pass.Fset.Position(n.Pos()).Filename, "_test.go")
}

func funcBody(fn ast.Node) *ast.BlockStmt {
	switch f := fn.(type) {
	case *ast.BlockStmt:
		return f
	case *ast.FuncDecl:
		return f.Body
	case *ast.FuncLit:
		return f.Body
	}
	return nil
}

func funcType(info *types.Info, fn ast.Node) *types.Signature {
	switch f := fn.(type) {
	case *ast.FuncDecl:
		if obj, ok := info.Defs[f.Name]; ok && obj != nil {
			return obj.Type().(*types.Signature)
		}
	case *ast.FuncLit:
		if t, ok := info.Types[f].Type.(*types.Signature); ok {
			return t
		}
	}
	return nil
}

// inspectFunc walks a function body without descending into nested function literals.
func inspectFunc(body *ast.BlockStmt, fn func(ast.Node) bool) {
	if body == nil {
		return
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok && n != body {
			return false
		}
		return fn(n)
	})
}

// compositeOf returns the composite literal e builds, looking through & and parentheses.
func compositeOf(e ast.Expr) *ast.CompositeLit {
	e = unparen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = unparen(u.X)
	}
	lit, _ := e.(*ast.CompositeLit)
	return lit
}

func litField(lit *ast.CompositeLit, name string) (*ast.KeyValueExpr, bool) {
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == name {
				return kv, true
			}
		}
	}
	return nil, false
}

// litFields returns the keyed fields of a struct literal.
func litFields(lit *ast.CompositeLit) map[string]ast.Expr {
	fields := map[string]ast.Expr{}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				fields[key.Name] = kv.Value
			}
		}
	}
	return fields
}

// calls reports whether body makes a call that match accepts, itself or through same-package functions up
// to depth calls away.
func (pi *pkgInfo) calls(body ast.Node, depth int, match func(*ast.CallExpr) bool) bool {
	return anyNode(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || match(call) {
			return ok
		}
		fd := pi.declOf(call)
		return fd != nil && depth > 0 && pi.calls(fd.Body, depth-1, match)
	})
}

// anyNode reports whether match accepts a node of the tree at root.
func anyNode(root ast.Node, match func(ast.Node) bool) bool {
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		found = found || n != nil && match(n)
		return !found
	})
	return found
}

// inspectFiles walks the package's files, other than its tests.
func inspectFiles(pass *analysis.Pass, fn func(ast.Node) bool) {
	for _, f := range pass.Files {
		if !isTestFile(pass, f) {
			ast.Inspect(f, fn)
		}
	}
}

// fieldRecv returns the type whose field e reads, when e selects a field called one of names.
func fieldRecv(info *types.Info, e ast.Expr, names ...string) types.Type {
	sel, ok := unparen(e).(*ast.SelectorExpr)
	if !ok || !slices.Contains(names, sel.Sel.Name) {
		return nil
	}
	if s, ok := info.Selections[sel]; ok && s.Kind() == types.FieldVal {
		return s.Recv()
	}
	return nil
}

// usedObj returns the object e names, as an identifier or a selector.
func usedObj(info *types.Info, e ast.Expr) types.Object {
	switch x := unparen(e).(type) {
	case *ast.Ident:
		return info.Uses[x]
	case *ast.SelectorExpr:
		return info.Uses[x.Sel]
	}
	return nil
}

// usesObj reports whether e mentions obj.
func usesObj(info *types.Info, e ast.Node, obj types.Object) bool {
	return anyNode(e, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		return ok && info.Uses[id] == obj
	})
}

// isPkgVar reports whether obj is a package-level variable.
func isPkgVar(obj types.Object) bool {
	v, ok := obj.(*types.Var)
	return ok && v.Pkg() != nil && v.Parent() == v.Pkg().Scope()
}

// ownPkgVar returns the package-level variable of the package being linted at the root of e: v in v,
// v.f, v[i] or *v.
func (pi *pkgInfo) ownPkgVar(e ast.Expr) *types.Var {
	if v, ok := rootObj(pi.pass.TypesInfo, e).(*types.Var); ok && isPkgVar(v) && v.Pkg() == pi.pass.Pkg {
		return v
	}
	return nil
}

// initOf returns what a package-level variable of the package being linted is declared with, when nothing
// else sets it.
func (pi *pkgInfo) initOf(v types.Object) ast.Expr {
	if !isPkgVar(v) || v.Pkg() != pi.pass.Pkg {
		return nil
	}
	if pv := pi.pkgVar(v); !pv.changed {
		return pv.init
	}
	return nil
}

// refersTo reports whether e is v, its address or its field: v, &v or v.field.
func refersTo(info *types.Info, e ast.Expr, v types.Object, field string) bool {
	e = unparen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = unparen(u.X)
	}
	if sel, ok := e.(*ast.SelectorExpr); ok && sel.Sel.Name == field {
		e = sel.X
	}
	id := identOf(e)
	return id != nil && info.ObjectOf(id) == v
}

// errorsIsAs matches errors.Is(err, target) and errors.As(err, &target), and returns their arguments.
func errorsIsAs(info *types.Info, e ast.Expr) (err, target ast.Expr, ok bool) {
	call, isCall := unparen(e).(*ast.CallExpr)
	if !isCall || len(call.Args) != 2 || !isPkgFunc(calleeObj(info, call), "errors", "Is", "As") {
		return nil, nil, false
	}
	return call.Args[0], call.Args[1], true
}

// assignsField reports whether the code at root assigns the field name of a value isType accepts, which
// the fields of a literal don't show.
func assignsField(info *types.Info, root ast.Node, name string, isType func(types.Type) bool) bool {
	return anyNode(root, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		return ok && slices.ContainsFunc(as.Lhs, func(lhs ast.Expr) bool {
			sel, ok := unparen(lhs).(*ast.SelectorExpr)
			return ok && sel.Sel.Name == name && isType(info.TypeOf(sel.X))
		})
	})
}

// checks wraps the run function of an analyzer that only reports, with what they all start with: a config
// that can't be read fails the run, and a package without files has nothing to check.
func checks(run func(pass *analysis.Pass, pi *pkgInfo, cfg *Config)) func(*analysis.Pass) (any, error) {
	return func(pass *analysis.Pass) (any, error) {
		if err := ConfigError(pass); err != nil {
			return nil, err
		}
		if len(pass.Files) > 0 {
			run(pass, infoFor(pass), ConfigFor(pass))
		}
		return nil, nil
	}
}

// taglessSwitch returns the switch cc is a case of when it has no tag, so its cases are conditions.
func (pi *pkgInfo) taglessSwitch(cc *ast.CaseClause) *ast.SwitchStmt {
	if sw, ok := pi.parents[pi.parents[cc]].(*ast.SwitchStmt); ok && sw.Tag == nil {
		return sw
	}
	return nil
}

// returned returns what a return statement of a function with this signature gives result idx: an
// expression, or the call whose results it passes on. Both are nil for a return with no values.
func returned(ret *ast.ReturnStmt, sig *types.Signature, idx int) (value ast.Expr, call *ast.CallExpr) {
	switch {
	case len(ret.Results) == sig.Results().Len() && idx < len(ret.Results):
		return ret.Results[idx], nil
	case len(ret.Results) == 1:
		call, _ = unparen(ret.Results[0]).(*ast.CallExpr)
	}
	return nil, call
}

// pathWithin reports whether the import path is root or a package under it.
func pathWithin(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

// outerValue returns the expression e is used as, past the parentheses and & around it, and whether its
// address is taken.
func (pi *pkgInfo) outerValue(e ast.Expr) (outer ast.Expr, addressed bool) {
	for {
		switch p := pi.parents[e].(type) {
		case *ast.ParenExpr:
			e = p
			continue
		case *ast.UnaryExpr:
			if p.Op == token.AND {
				e, addressed = p, true
				continue
			}
		}
		return e, addressed
	}
}

// storedIn returns the expression a composite literal, or its address, is assigned to or declared as, and
// nil when it's used any other way.
func (pi *pkgInfo) storedIn(lit *ast.CompositeLit) ast.Expr {
	value, _ := pi.outerValue(lit)
	switch p := pi.parents[value].(type) {
	case *ast.AssignStmt:
		if i := slices.Index(p.Rhs, value); i >= 0 && len(p.Lhs) == len(p.Rhs) {
			return p.Lhs[i]
		}
	case *ast.ValueSpec:
		if i := slices.Index(p.Values, value); i >= 0 && i < len(p.Names) {
			return p.Names[i]
		}
	}
	return nil
}
