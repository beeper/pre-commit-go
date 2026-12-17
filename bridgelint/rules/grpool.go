package rules

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/token"
	"go/types"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// poolKind is what an http.Client or a transport sends its requests through.
type poolKind uint8

const (
	// poolNone is a value that can't send a request, like a nil *http.Client.
	poolNone poolKind = iota
	poolShared
	poolOwn
	poolUnknown
)

// join combines two places a value can come from: it's shared only when every one is.
func (a poolKind) join(b poolKind) poolKind {
	switch {
	case a == poolNone:
		return b
	case b == poolNone || a == b:
		return a
	}
	return poolUnknown
}

// sharedPoolDepth is how many calls into functions of the package are followed from a Do.
const sharedPoolDepth = 3

// nonCredentialHeaders are standard HTTP headers that describe the request or the client, not who is
// making it, keyed by their canonical form.
var nonCredentialHeaders = map[string]bool{
	"Accept":                    true,
	"Accept-Charset":            true,
	"Accept-Encoding":           true,
	"Accept-Language":           true,
	"Cache-Control":             true,
	"Connection":                true,
	"Content-Disposition":       true,
	"Content-Encoding":          true,
	"Content-Language":          true,
	"Content-Length":            true,
	"Content-Md5":               true,
	"Content-Range":             true,
	"Content-Type":              true,
	"Date":                      true,
	"Dnt":                       true,
	"Expect":                    true,
	"Host":                      true,
	"If-Match":                  true,
	"If-Modified-Since":         true,
	"If-None-Match":             true,
	"If-Range":                  true,
	"If-Unmodified-Since":       true,
	"Keep-Alive":                true,
	"Origin":                    true,
	"Pragma":                    true,
	"Priority":                  true,
	"Range":                     true,
	"Referer":                   true,
	"Sec-Ch-Ua":                 true,
	"Sec-Ch-Ua-Mobile":          true,
	"Sec-Ch-Ua-Platform":        true,
	"Sec-Fetch-Dest":            true,
	"Sec-Fetch-Mode":            true,
	"Sec-Fetch-Site":            true,
	"Sec-Fetch-User":            true,
	"Te":                        true,
	"Trailer":                   true,
	"Transfer-Encoding":         true,
	"Upgrade":                   true,
	"Upgrade-Insecure-Requests": true,
	"User-Agent":                true,
	"Via":                       true,
	"X-Requested-With":          true,
}

// fieldWrites is everything the package stores in a struct field of its own: the values of keyed
// literals (a literal without the field gives it its zero value) and assignments.
type fieldWrites struct {
	srcs []source
	// opaque is set when the field can change in a way that isn't a value to follow: an unkeyed literal,
	// an assignment like +=, or its address being taken.
	opaque bool
}

type poolResult struct {
	kind poolKind
	why  string
}

type sharedPool struct {
	pass *analysis.Pass
	pi   *pkgInfo
	info *types.Info
	fo   *follower
	// fields holds the package's writes to struct fields, outside tests.
	fields map[*types.Var]*fieldWrites
	// retransported holds the clients whose Transport is assigned after they're built: local and
	// package-level variables and struct fields.
	retransported map[types.Object]bool
	memo          map[*types.Var]poolResult
	visiting      map[*types.Var]bool
	// why describes the first shared pool found for the Do being checked.
	why string
	// params collects the parameters of the function being checked that would be per-login state if
	// their caller passed it, when it's set, and paramWhat what they're sent as.
	params    map[int]bool
	paramWhat string
	// sending is what the value being checked is about to be sent as.
	sending string
	// lib is set when the package is a library the bridge depends on: a package of another module.
	lib bool
	// instRoot is the variable the first per-login field found was read from, and instFrame the function
	// it was read in.
	instRoot  *types.Var
	instFrame *frame
}

func newSharedPool(pass *analysis.Pass, pi *pkgInfo) *sharedPool {
	sp := &sharedPool{
		pass:          pass,
		pi:            pi,
		info:          pass.TypesInfo,
		fields:        map[*types.Var]*fieldWrites{},
		retransported: map[types.Object]bool{},
		memo:          map[*types.Var]poolResult{},
		visiting:      map[*types.Var]bool{},
		lib:           isLibrary(pass),
	}
	sp.scanWrites()
	return sp
}

// GRPoolAnalyzer is GR014. It's apart from GRAnalyzer because it passes what functions do with their
// parameters to importers as facts, and an analyzer with facts runs on every dependency too.
var GRPoolAnalyzer = &analysis.Analyzer{
	Name:      "grpool",
	Doc:       "credentials sent through a connection pool shared by every login (GR014)",
	Run:       checks(runGRPool),
	FactTypes: []analysis.Fact{new(sharedPoolFact), new(sharedPoolReqFact), new(libPoolFact), new(runtimeFieldFact)},
}

// libPoolDepth is how many callers in a library a credential request is passed up through.
const libPoolDepth = 3

// sharedPoolReqFact records that a function sends a request it's handed as a parameter through a
// connection pool shared by every login on the process, so a caller that sets credentials on it is
// reported.
type sharedPoolReqFact struct {
	Params []int
	Why    string
}

func (*sharedPoolReqFact) AFact() {}

func (f *sharedPoolReqFact) String() string {
	return fmt.Sprintf("sharedPoolReq%v", f.Params)
}

// libPoolFact records that a method of a library sends credentials kept in its receiver through a
// connection pool shared by every login on the process, one the bridge can't replace. A bridge calling it
// on a client that belongs to one login is reported.
type libPoolFact struct {
	Why string
	// Depth is how many calls the method is from the one that makes the request.
	Depth int
}

func (*libPoolFact) AFact() {}

func (f *libPoolFact) String() string {
	return fmt.Sprintf("libPool(%d)", f.Depth)
}

// isLibrary reports whether the package belongs to a module other than the one being linted, and is one
// whose functions are followed.
func isLibrary(pass *analysis.Pass) bool {
	m := pass.Module
	return m != nil && m.Path != "" && !m.Main && !notFollowed(pass.Pkg.Path())
}

// runtimeFieldFact records that a package stores values other than constants in a string field of its
// own, so they can differ between instances: a field of a login result read by an importer counts as
// that login's state.
type runtimeFieldFact struct{}

func (*runtimeFieldFact) AFact()         {}
func (*runtimeFieldFact) String() string { return "runtimeField" }

// sharedPoolFact records that a function sends some of its parameters as credentials through a
// connection pool shared by every login on the process, so a caller handing it per-login state is
// reported.
type sharedPoolFact struct {
	// Params are the indexes of the parameters sent.
	Params []int
	What   string
	Why    string
}

func (*sharedPoolFact) AFact() {}

func (f *sharedPoolFact) String() string {
	return fmt.Sprintf("sharedPool%v", f.Params)
}

func runGRPool(pass *analysis.Pass, pi *pkgInfo, _ *Config) {
	if inGOROOT(pass) {
		return
	}
	checkSharedPool(pass, pi)
}

// inGOROOT reports whether the package is part of the standard library, which is analysed for facts like
// every dependency but has no logins.
func inGOROOT(pass *analysis.Pass) bool {
	root := build.Default.GOROOT
	if root == "" || len(pass.Files) == 0 {
		return false
	}
	name := pass.Fset.File(pass.Files[0].Pos()).Name()
	return strings.HasPrefix(name, filepath.Join(root, "src")+string(filepath.Separator))
}

// checkSharedPool implements GR014.
func checkSharedPool(pass *analysis.Pass, pi *pkgInfo) {
	sp := newSharedPool(pass, pi)
	summaries := map[*types.Func]*sharedPoolFact{}
	reqSummaries := map[*types.Func]*sharedPoolReqFact{}
	libFacts := map[*types.Func]*libPoolFact{}
	declFunc := func(fr *frame) *types.Func {
		if fr == nil || fr.decl == nil || fr.fn != fr.decl {
			return nil
		}
		f, _ := pass.TypesInfo.Defs[fr.decl.Name].(*types.Func)
		return f
	}
	summarise := func(fr *frame, params map[int]bool, what, why string) bool {
		f := declFunc(fr)
		if f == nil {
			return false
		}
		s := summaries[f]
		if s == nil {
			s = &sharedPoolFact{What: what, Why: why}
			summaries[f] = s
		}
		changed := false
		for i := range params {
			if !slices.Contains(s.Params, i) {
				s.Params = append(s.Params, i)
				changed = true
			}
		}
		slices.Sort(s.Params)
		return changed
	}
	summariseReq := func(fr *frame, i int, why string) bool {
		f := declFunc(fr)
		if f == nil {
			return false
		}
		s := reqSummaries[f]
		if s == nil {
			s = &sharedPoolReqFact{Why: why}
			reqSummaries[f] = s
		}
		if slices.Contains(s.Params, i) {
			return false
		}
		s.Params = append(s.Params, i)
		slices.Sort(s.Params)
		return true
	}
	// found handles a request that carries per-login state through a shared pool. In a library nothing is
	// reported: the method making it is recorded for the bridge, when the state is kept in its receiver.
	found := func(fr *frame, n ast.Node, why, msg string) {
		if !sp.lib {
			report(pass, n, GR014, msg)
			return
		}
		f := declFunc(fr)
		if f == nil || sp.instRoot == nil || !sp.fromRecv(sp.instFrame, sp.instRoot) {
			return
		}
		libFacts[f] = &libPoolFact{Why: why}
	}
	var calls []*ast.CallExpr
	for _, fd := range pi.declsInOrder() {
		if isTestFile(pass, fd) {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
			obj := calleeObj(pass.TypesInfo, call)
			if !ok || len(call.Args) != 1 || !isPkgFunc(obj, "net/http", "Do") || !isNamed(recvType(obj), "net/http", "Client") {
				if f, ok := obj.(*types.Func); ok && f.Pkg() != nil && !notFollowed(f.Pkg().Path()) {
					calls = append(calls, call)
				}
				return true
			}
			sp.reset()
			fr := pi.frame(pi.enclosingFunc(call), sharedPoolDepth)
			if sp.client(fr, sel.X) != poolShared {
				return true
			}
			why := sp.why
			sp.reset()
			sp.params = map[int]bool{}
			if what := sp.requestCreds(fr, call.Args[0]); what != "" {
				found(fr, call, why, fmt.Sprintf("the request sets %s from this login's state but goes through %s, a connection pool shared by every login on the process; give each login its own http.Transport", what, why))
			} else if len(sp.params) > 0 {
				summarise(fr, sp.params, sp.paramWhat, why)
			} else if i := sp.requestParam(fr, call.Args[0]); i >= 0 {
				summariseReq(fr, i, why)
			}
			return true
		})
	}
	// A function whose parameter is sent is reported where it's called with per-login state, and passes
	// the summary on to its own caller when it hands on a parameter of its own.
	summaryOf := func(f *types.Func) *sharedPoolFact {
		f = f.Origin()
		if s := summaries[f]; s != nil {
			return s
		}
		if f.Pkg() == pass.Pkg {
			return nil
		}
		var fact sharedPoolFact
		if pass.ImportObjectFact(f, &fact) {
			return &fact
		}
		return nil
	}
	reqSummaryOf := func(f *types.Func) *sharedPoolReqFact {
		f = f.Origin()
		if s := reqSummaries[f]; s != nil {
			return s
		}
		if f.Pkg() == pass.Pkg {
			return nil
		}
		var fact sharedPoolReqFact
		if pass.ImportObjectFact(f, &fact) {
			return &fact
		}
		return nil
	}
	reported := map[*ast.CallExpr]bool{}
	for changed := true; changed; {
		changed = false
		for _, call := range calls {
			if reported[call] {
				continue
			}
			f := calleeObj(pass.TypesInfo, call).(*types.Func)
			s, rs := summaryOf(f), reqSummaryOf(f)
			if s == nil && rs == nil {
				continue
			}
			if sig := f.Type().(*types.Signature); sig.Variadic() || sig.Params().Len() != len(call.Args) {
				continue
			}
			fr := pi.frame(pi.enclosingFunc(call), sharedPoolDepth)
			if s != nil {
				for _, i := range s.Params {
					sp.reset()
					sp.params = map[int]bool{}
					if sp.instance(fr, call.Args[i]) {
						reported[call] = true
						found(fr, call, s.Why, fmt.Sprintf("%s puts this login's state in %s and sends it through %s, a connection pool shared by every login on the process; give each login its own http.Transport", calleeName(f), s.What, s.Why))
						break
					}
					if len(sp.params) > 0 && summarise(fr, sp.params, s.What, s.Why) {
						changed = true
					}
				}
			}
			if rs == nil || reported[call] {
				continue
			}
			for _, i := range rs.Params {
				sp.reset()
				sp.params = map[int]bool{}
				if what := sp.requestCreds(fr, call.Args[i]); what != "" {
					reported[call] = true
					found(fr, call, rs.Why, fmt.Sprintf("the request sets %s from this login's state and %s sends it through %s, a connection pool shared by every login on the process; give each login its own http.Transport", what, calleeName(f), rs.Why))
					break
				}
				if len(sp.params) > 0 && summarise(fr, sp.params, sp.paramWhat, rs.Why) {
					changed = true
				}
				sp.reset()
				if j := sp.requestParam(fr, call.Args[i]); j >= 0 && summariseReq(fr, j, rs.Why) {
					changed = true
				}
			}
		}
	}
	for f, s := range summaries {
		pass.ExportObjectFact(f, s)
	}
	for f, s := range reqSummaries {
		pass.ExportObjectFact(f, s)
	}
	if sp.lib {
		sp.spreadLib(calls, libFacts)
	} else if pi.isBridge {
		sp.reportLibCalls(calls)
	}
	for f := range sp.fields {
		if f.Pkg() == pass.Pkg && isStringType(f.Type()) && sp.setAtRuntime(f) {
			pass.ExportObjectFact(f, new(runtimeFieldFact))
		}
	}
}

// libFactOf returns the libPoolFact of a method of another package, or of the package's own from facts.
func (sp *sharedPool) libFactOf(f *types.Func, facts map[*types.Func]*libPoolFact) *libPoolFact {
	f = f.Origin()
	if sig, ok := f.Type().(*types.Signature); !ok || sig.Recv() == nil {
		return nil
	}
	if f.Pkg() == sp.pass.Pkg {
		return facts[f]
	}
	var fact libPoolFact
	if sp.pass.ImportObjectFact(f, &fact) {
		return &fact
	}
	return nil
}

// spreadLib passes the library's credential requests up to the methods that make them on their own
// receiver, so the methods a bridge calls carry them, and exports them. A library that hands out its
// clients or transports, or lets them be replaced, exports none: the bridge may give each login its own.
func (sp *sharedPool) spreadLib(calls []*ast.CallExpr, facts map[*types.Func]*libPoolFact) {
	if len(facts) == 0 && !slices.ContainsFunc(calls, func(c *ast.CallExpr) bool {
		f, _ := calleeObj(sp.info, c).(*types.Func)
		return f != nil && f.Pkg() != sp.pass.Pkg && sp.libFactOf(f, nil) != nil
	}) {
		return
	}
	if exposesPool(sp.pass.Pkg) {
		return
	}
	for changed := true; changed; {
		changed = false
		for _, call := range calls {
			f := calleeObj(sp.info, call).(*types.Func)
			fact := sp.libFactOf(f, facts)
			if fact == nil || fact.Depth >= libPoolDepth {
				continue
			}
			sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
			if !ok {
				continue
			}
			fr := sp.pi.frame(sp.pi.enclosingFunc(call), 0)
			if fr.decl == nil || fr.fn != fr.decl || isTestFile(sp.pass, fr.decl) {
				continue
			}
			caller, _ := sp.info.Defs[fr.decl.Name].(*types.Func)
			sig := funcType(sp.info, fr.decl)
			if caller == nil || sig == nil || sig.Recv() == nil || rootObj(sp.info, sel.X) != sig.Recv() {
				continue
			}
			if cur := facts[caller]; cur == nil || cur.Depth > fact.Depth+1 {
				facts[caller] = &libPoolFact{Why: fact.Why, Depth: fact.Depth + 1}
				changed = true
			}
		}
	}
	for f, fact := range facts {
		sp.pass.ExportObjectFact(f, fact)
	}
}

// reportLibCalls reports the bridge's calls to library methods that send their receiver's credentials
// through a shared pool, made on a library client that belongs to one login. Each method is reported once
// per package, at its first such call: the fix is in the library, not at the calls.
func (sp *sharedPool) reportLibCalls(calls []*ast.CallExpr) {
	reported := map[*types.Func]bool{}
	for _, call := range calls {
		f := calleeObj(sp.info, call).(*types.Func).Origin()
		if f.Pkg() == sp.pass.Pkg || reported[f] {
			continue
		}
		fact := sp.libFactOf(f, nil)
		sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
		if fact == nil || !ok {
			continue
		}
		s, ok := sp.info.Selections[sel]
		if !ok || s.Kind() != types.MethodVal {
			continue
		}
		sp.reset()
		fr := sp.pi.frame(sp.pi.enclosingFunc(call), sharedPoolDepth)
		if !sp.loginClient(fr, sel.X, s.Index()) {
			continue
		}
		reported[f] = true
		name := f.Pkg().Name() + "." + calleeName(f)
		if recvTypeName(f) == "" {
			name = calleeName(f)
		}
		report(sp.pass, call, GR014, fmt.Sprintf("%s sends this login's credentials through %s, a connection pool shared by every login on the process; give the library client its own http.Transport", name, fact.Why))
	}
}

// loginClient reports whether e, the library client a method is called on through the embedded fields
// at path, belongs to one login: it's kept in a field of the bridge's NetworkAPI or LoginProcess that the
// package only sets to values it builds, or it's built in a method of one of those.
func (sp *sharedPool) loginClient(fr *frame, e ast.Expr, path []int) bool {
	e = unparen(e)
	if t := sp.info.TypeOf(e); len(path) > 1 && sp.perLoginType(t) {
		// The method is promoted from a field embedded in the login's own type.
		if root, ok := rootObj(sp.info, e).(*types.Var); !ok || isPkgVar(root) {
			return false
		}
		st, ok := derefStruct(t)
		if !ok || path[0] >= st.NumFields() {
			return false
		}
		return sp.builtField(st.Field(path[0]))
	}
	switch x := e.(type) {
	case *ast.StarExpr:
		return sp.loginClient(fr, x.X, nil)
	case *ast.SelectorExpr:
		s, ok := sp.info.Selections[x]
		if !ok || s.Kind() != types.FieldVal || len(s.Index()) != 1 || !sp.perLoginType(sp.info.TypeOf(x.X)) {
			return false
		}
		if root, ok := rootObj(sp.info, x.X).(*types.Var); !ok || isPkgVar(root) {
			return false
		}
		f, ok := s.Obj().(*types.Var)
		return ok && sp.builtField(f)
	case *ast.Ident:
		v, ok := sp.info.Uses[x].(*types.Var)
		if !ok || isPkgVar(v) || fr == nil || fr.fn == nil {
			return false
		}
		srcs, addressed := sp.fo.held(fr, v, x, nil)
		if addressed || len(srcs) == 0 {
			return false
		}
		inLogin := false
		if sig := funcType(sp.info, fr.decl); sig != nil && sig.Recv() != nil {
			inLogin = sp.perLoginType(sig.Recv().Type())
		}
		for _, s := range srcs {
			ok := false
			sp.fo.follow(s, func(fr *frame, e ast.Expr) {
				ok = inLogin && sp.built(e) || sp.loginClient(fr, e, nil)
			}, func(fr *frame, c *ast.CallExpr, idx int) {
				ok = inLogin && sp.builtCall(c)
			})
			if !ok {
				return false
			}
		}
		return true
	}
	return false
}

// perLoginType reports whether t is one of the bridge's types that exist once per login: a NetworkAPI
// or a LoginProcess.
func (sp *sharedPool) perLoginType(t types.Type) bool {
	if t == nil || sp.pi.bridgev2 == nil {
		return false
	}
	for _, name := range []string{"NetworkAPI", "LoginProcess"} {
		if implements(t, ifaceIn(sp.pi.bridgev2, name)) {
			return true
		}
	}
	return false
}

// builtField reports whether everything the package stores in the field is a value it builds, so it
// isn't shared with anything else.
func (sp *sharedPool) builtField(f *types.Var) bool {
	fw := sp.fields[f]
	if f.Pkg() != sp.pass.Pkg || fw == nil || fw.opaque || len(fw.srcs) == 0 {
		return false
	}
	built := false
	for _, s := range fw.srcs {
		switch {
		case s.zero:
			continue
		case s.unknown:
			return false
		case s.expr != nil:
			if isNilIdent(sp.info, s.expr) {
				continue
			}
			if !sp.built(s.expr) {
				return false
			}
		case s.call != nil:
			if !sp.builtCall(s.call) {
				return false
			}
		default:
			return false
		}
		built = true
	}
	return built
}

// built reports whether e is a new value: a composite literal, its address, or what a function (not a
// method) returns.
func (sp *sharedPool) built(e ast.Expr) bool {
	if compositeOf(e) != nil {
		return true
	}
	call, ok := unparen(e).(*ast.CallExpr)
	return ok && sp.builtCall(call)
}

func (sp *sharedPool) builtCall(call *ast.CallExpr) bool {
	f, ok := calleeObj(sp.info, call).(*types.Func)
	if !ok {
		return false
	}
	sig, ok := f.Type().(*types.Signature)
	return ok && sig.Recv() == nil && sig.Results().Len() > 0
}

// derefStruct returns the struct t is, or points to.
func derefStruct(t types.Type) (*types.Struct, bool) {
	if p, ok := types.Unalias(t).Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	st, ok := types.Unalias(t).Underlying().(*types.Struct)
	return st, ok
}

// exposesPool reports whether the package hands out an *http.Client, *http.Transport or http.RoundTripper
// from an exported function or method, which a bridge could give its own transport.
func exposesPool(pkg *types.Package) bool {
	exposes := func(f *types.Func) bool {
		if !f.Exported() {
			return false
		}
		res := f.Type().(*types.Signature).Results()
		for i := 0; i < res.Len(); i++ {
			if isPoolType(res.At(i).Type()) {
				return true
			}
		}
		return false
	}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		switch obj := scope.Lookup(name).(type) {
		case *types.Func:
			if exposes(obj) {
				return true
			}
		case *types.TypeName:
			named, ok := types.Unalias(obj.Type()).(*types.Named)
			if !ok {
				continue
			}
			for m := range named.Methods() {
				if exposes(m) {
					return true
				}
			}
		}
	}
	return false
}

func isPoolType(t types.Type) bool {
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		return isNamed(p.Elem(), "net/http", "Client") || isNamed(p.Elem(), "net/http", "Transport")
	}
	return isNamed(t, "net/http", "RoundTripper")
}

// fromRecv reports whether v, read in fr, is the receiver of the function the check started in, followed
// back through the receivers and arguments of the helpers that were entered.
func (sp *sharedPool) fromRecv(fr *frame, v *types.Var) bool {
	for fr != nil && fr.decl != nil && v != nil {
		sig := funcType(sp.info, fr.decl)
		if sig == nil {
			return false
		}
		switch arg, isArg := fr.args[v]; {
		case sig.Recv() != nil && sig.Recv() == v:
			if fr.caller == nil {
				return true
			}
			sel, ok := unparen(fr.call.Fun).(*ast.SelectorExpr)
			if !ok {
				return false
			}
			v, _ = rootObj(sp.info, sel.X).(*types.Var)
		case isArg && fr.caller != nil:
			v, _ = rootObj(sp.info, arg).(*types.Var)
		default:
			return false
		}
		fr = fr.caller
	}
	return false
}

// requestParam returns the index of the parameter of the function in fr that the request e is, followed
// through locals and WithContext and Clone, or -1.
func (sp *sharedPool) requestParam(fr *frame, e ast.Expr) int {
	if fr == nil || fr.fn == nil || fr.fn != fr.decl || fr.caller != nil {
		return -1
	}
	switch x := unparen(e).(type) {
	case *ast.Ident:
		v, ok := sp.info.Uses[x].(*types.Var)
		if !ok || isPkgVar(v) {
			return -1
		}
		srcs, addressed := sp.fo.held(fr, v, x, nil)
		if addressed || len(srcs) == 0 {
			return -1
		}
		idx := -1
		for _, s := range srcs {
			i := -1
			if s.unknown && s.node == nil && s.fr == fr {
				i = paramIndex(sp.info, fr.decl, v)
			} else {
				sp.fo.follow(s, func(inner *frame, e ast.Expr) {
					if inner == fr {
						i = sp.requestParam(fr, e)
					}
				}, func(*frame, *ast.CallExpr, int) {})
			}
			if i < 0 || idx >= 0 && i != idx {
				return -1
			}
			idx = i
		}
		return idx
	case *ast.CallExpr:
		obj := calleeObj(sp.info, x)
		if sel, ok := unparen(x.Fun).(*ast.SelectorExpr); ok && isPkgFunc(obj, "net/http", "WithContext", "Clone") && isNamed(recvType(obj), "net/http", "Request") {
			return sp.requestParam(fr, sel.X)
		}
	}
	return -1
}

// calleeName names a function as a caller writes it: pkg.Func, or Type.Method.
func calleeName(f *types.Func) string {
	if name := recvTypeName(f); name != "" {
		return name + "." + f.Name()
	}
	return f.Pkg().Name() + "." + f.Name()
}

func (sp *sharedPool) reset() {
	sp.fo = newFollower(sp.pi).withArgs()
	sp.why = ""
	sp.params = nil
	sp.paramWhat = ""
	sp.instRoot, sp.instFrame = nil, nil
}

// scanWrites records what the package writes to struct fields, its own and other packages', and the
// clients whose Transport is replaced after they're built.
func (sp *sharedPool) scanWrites() {
	info := sp.info
	writes := func(f *types.Var) *fieldWrites {
		fw := sp.fields[f]
		if fw == nil {
			fw = &fieldWrites{}
			sp.fields[f] = fw
		}
		return fw
	}
	ownField := func(e ast.Expr) *types.Var {
		sel, ok := unparen(e).(*ast.SelectorExpr)
		if !ok {
			return nil
		}
		s, ok := info.Selections[sel]
		if !ok || s.Kind() != types.FieldVal {
			return nil
		}
		f, _ := s.Obj().(*types.Var)
		return f
	}
	for _, file := range sp.pass.Files {
		if isTestFile(sp.pass, file) {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				named := namedType(info.TypeOf(x))
				if named == nil {
					return true
				}
				st, ok := named.Underlying().(*types.Struct)
				if !ok {
					return true
				}
				fr := sp.pi.frame(sp.pi.enclosingFunc(x), sharedPoolDepth)
				keyed := len(x.Elts) == 0
				if len(x.Elts) > 0 {
					_, keyed = x.Elts[0].(*ast.KeyValueExpr)
				}
				for i := 0; i < st.NumFields(); i++ {
					f := st.Field(i)
					fw := writes(f)
					if !keyed {
						fw.opaque = true
						continue
					}
					if kv, ok := litField(x, f.Name()); ok {
						fw.srcs = append(fw.srcs, source{fr: fr, node: kv, expr: kv.Value})
					} else {
						fw.srcs = append(fw.srcs, source{fr: fr, node: x, zero: true})
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					if sel, ok := unparen(lhs).(*ast.SelectorExpr); ok && sel.Sel.Name == "Transport" && isNamed(info.TypeOf(sel.X), "net/http", "Client") {
						if f := ownField(sel.X); f != nil {
							sp.retransported[f] = true
						} else if obj := usedObj(info, sel.X); obj != nil {
							sp.retransported[obj] = true
						}
					}
					f := ownField(lhs)
					if f == nil {
						continue
					}
					fw := writes(f)
					if x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
						fw.opaque = true
						continue
					}
					a := varAssign{node: x, rhs: x.Rhs, idx: i, lhsLen: len(x.Lhs)}
					s := source{fr: sp.pi.frame(sp.pi.enclosingFunc(x), sharedPoolDepth), node: x, idx: i}
					if s.expr, s.call = a.value(); s.expr == nil && s.call == nil {
						s.unknown = true
					}
					fw.srcs = append(fw.srcs, s)
				}
			case *ast.UnaryExpr:
				if x.Op == token.AND {
					if f := ownField(x.X); f != nil {
						writes(f).opaque = true
					}
				}
			case *ast.IncDecStmt:
				if f := ownField(x.X); f != nil {
					writes(f).opaque = true
				}
			}
			return true
		})
	}
}

func (sp *sharedPool) shared(why string) poolKind {
	if sp.why == "" {
		sp.why = why
	}
	return poolShared
}

// zeroPool is what a variable or field of type t holds before it's set: a client or transport value
// that's nil can't send anything, and a zero http.Client or a nil RoundTripper uses
// http.DefaultTransport.
func (sp *sharedPool) zeroPool(t types.Type) poolKind {
	switch types.Unalias(t).Underlying().(type) {
	case *types.Pointer:
		return poolNone
	case *types.Interface:
		return sp.shared("http.DefaultTransport")
	}
	if isNamed(t, "net/http", "Client") {
		return sp.shared("http.DefaultTransport")
	}
	return poolUnknown
}

// sources joins what each source of a value is, classified by expr.
func (sp *sharedPool) sources(srcs []source, t types.Type, expr func(fr *frame, e ast.Expr) poolKind) poolKind {
	if len(srcs) == 0 {
		return poolUnknown
	}
	k := poolNone
	for _, s := range srcs {
		var sk poolKind
		switch {
		case s.zero:
			sk = sp.zeroPool(t)
		case s.unknown:
			sk = poolUnknown
		default:
			sk = poolUnknown
			sp.fo.follow(s, func(fr *frame, e ast.Expr) { sk = expr(fr, e) }, func(fr *frame, c *ast.CallExpr, idx int) {
				sk = sp.call(fr, c, idx, expr)
			})
		}
		if k = k.join(sk); k == poolUnknown || k == poolOwn {
			return poolUnknown
		}
	}
	return k
}

// call follows a call into a function of the package, to what it returns.
func (sp *sharedPool) call(fr *frame, call *ast.CallExpr, idx int, expr func(fr *frame, e ast.Expr) poolKind) poolKind {
	inner, done := sp.fo.enter(fr, call)
	defer done()
	if inner == nil {
		return poolUnknown
	}
	srcs, complete := sp.fo.results(inner, idx, nil)
	if !complete {
		return poolUnknown
	}
	sig := funcType(sp.info, inner.fn)
	return sp.sources(srcs, sig.Results().At(idx).Type(), expr)
}

// local follows a local variable to the values it can hold at use.
func (sp *sharedPool) local(fr *frame, v *types.Var, use ast.Node, expr func(fr *frame, e ast.Expr) poolKind) poolKind {
	if fr.fn == nil {
		return poolUnknown
	}
	srcs, _ := sp.fo.held(fr, v, use, nil)
	return sp.sources(srcs, v.Type(), expr)
}

// field follows a field of one of the package's structs to everything the package stores in it. Writes
// from other packages to an exported field aren't visible.
func (sp *sharedPool) field(f *types.Var, expr func(fr *frame, e ast.Expr) poolKind) poolKind {
	if r, ok := sp.memo[f]; ok {
		if r.kind == poolShared && sp.why == "" {
			sp.why = r.why
		}
		return r.kind
	}
	fw := sp.fields[f]
	// A bridge can set an exported field of a library's struct, which the library doesn't see.
	if f.Pkg() != sp.pass.Pkg || fw == nil || fw.opaque || sp.visiting[f] || sp.lib && f.Exported() {
		return poolUnknown
	}
	sp.visiting[f] = true
	outer := sp.why
	sp.why = ""
	k := sp.sources(fw.srcs, f.Type(), expr)
	why := sp.why
	if k != poolShared {
		why = ""
	}
	sp.why = outer
	if outer == "" {
		sp.why = why
	}
	delete(sp.visiting, f)
	sp.memo[f] = poolResult{k, why}
	return k
}

// client returns the pool an *http.Client or http.Client expression sends requests through.
func (sp *sharedPool) client(fr *frame, e ast.Expr) poolKind {
	e = unparen(e)
	switch x := e.(type) {
	case *ast.UnaryExpr:
		if x.Op != token.AND {
			return poolUnknown
		}
		return sp.client(fr, x.X)
	case *ast.CompositeLit:
		if !isNamed(sp.info.TypeOf(x), "net/http", "Client") {
			return poolUnknown
		}
		if len(x.Elts) > 0 {
			if _, keyed := x.Elts[0].(*ast.KeyValueExpr); !keyed {
				return poolUnknown
			}
		}
		kv, ok := litField(x, "Transport")
		if !ok {
			return sp.shared("http.DefaultTransport (an http.Client with no Transport)")
		}
		return sp.transport(fr, kv.Value)
	case *ast.StarExpr:
		return sp.client(fr, x.X)
	case *ast.Ident:
		if isNilIdent(sp.info, x) {
			return poolNone
		}
		v, ok := sp.info.Uses[x].(*types.Var)
		if !ok || sp.retransported[v] {
			return poolUnknown
		}
		if isPkgVar(v) {
			return sp.pkgVar(v)
		}
		return sp.local(fr, v, x, sp.client)
	case *ast.SelectorExpr:
		obj := usedObj(sp.info, x)
		if isPkgFunc(obj, "net/http", "DefaultClient") && isPkgVar(obj) && !sp.retransported[obj] {
			return sp.shared("http.DefaultClient")
		}
		if f, ok := sp.selectedField(x); ok && !sp.retransported[f] {
			return sp.field(f, sp.client)
		}
	case *ast.CallExpr:
		return sp.call(fr, x, 0, sp.client)
	}
	return poolUnknown
}

// pkgVar is what a package-level client or transport of the package is: one value shared by every
// login on the process.
func (sp *sharedPool) pkgVar(v *types.Var) poolKind {
	if v.Pkg() != sp.pass.Pkg || sp.lib && v.Exported() {
		return poolUnknown
	}
	if pv := sp.pi.pkgVar(v); pv.init == nil && !pv.changed {
		return poolNone
	}
	return sp.shared("package-level " + v.Name())
}

// selectedField returns the field a selector reads, when it's a field of one of the package's structs.
func (sp *sharedPool) selectedField(sel *ast.SelectorExpr) (*types.Var, bool) {
	s, ok := sp.info.Selections[sel]
	if !ok || s.Kind() != types.FieldVal {
		return nil, false
	}
	f, ok := s.Obj().(*types.Var)
	return f, ok && f.Pkg() == sp.pass.Pkg
}

// transport returns the pool a Transport value sends requests through.
func (sp *sharedPool) transport(fr *frame, e ast.Expr) poolKind {
	e = unparen(e)
	switch x := e.(type) {
	case *ast.UnaryExpr, *ast.CompositeLit:
		lit := compositeOf(x)
		if lit == nil || !isNamed(sp.info.TypeOf(lit), "net/http", "Transport") {
			return poolUnknown
		}
		// A transport built at package level is one value for the whole process.
		if fr == nil || fr.fn == nil {
			return sp.shared("a package-level http.Transport")
		}
		return poolOwn
	case *ast.Ident:
		if isNilIdent(sp.info, x) {
			return sp.shared("http.DefaultTransport")
		}
		v, ok := sp.info.Uses[x].(*types.Var)
		if !ok {
			return poolUnknown
		}
		if isPkgVar(v) {
			return sp.pkgVar(v)
		}
		return sp.local(fr, v, x, sp.transport)
	case *ast.SelectorExpr:
		obj := usedObj(sp.info, x)
		if isPkgFunc(obj, "net/http", "DefaultTransport") && isPkgVar(obj) {
			return sp.shared("http.DefaultTransport")
		}
		if f, ok := sp.selectedField(x); ok {
			return sp.field(f, sp.transport)
		}
	case *ast.TypeAssertExpr:
		return sp.transport(fr, x.X)
	case *ast.CallExpr:
		obj := calleeObj(sp.info, x)
		if isPkgFunc(obj, "net/http", "Clone") && isNamed(recvType(obj), "net/http", "Transport") {
			return poolOwn
		}
		return sp.call(fr, x, 0, sp.transport)
	}
	return poolUnknown
}

// requestCreds returns what credential from per-login state the request carries: a header set from a
// field of a struct value, basic auth or a cookie. It's empty when there's none, or it can't be told.
func (sp *sharedPool) requestCreds(fr *frame, e ast.Expr) string {
	e = unparen(e)
	switch x := e.(type) {
	case *ast.Ident:
		v, ok := sp.info.Uses[x].(*types.Var)
		if !ok || isPkgVar(v) {
			return ""
		}
		if what := sp.setsOn(fr, v, false); what != "" {
			return what
		}
		if fr.fn == nil {
			return ""
		}
		srcs, _ := sp.fo.held(fr, v, x, nil)
		for _, s := range srcs {
			what := ""
			sp.fo.follow(s, func(fr *frame, e ast.Expr) { what = sp.requestCreds(fr, e) }, func(fr *frame, c *ast.CallExpr, idx int) {
				what = sp.requestCredsCall(fr, c, idx)
			})
			if what != "" {
				return what
			}
		}
	case *ast.CallExpr:
		obj := calleeObj(sp.info, x)
		if sel, ok := unparen(x.Fun).(*ast.SelectorExpr); ok && isPkgFunc(obj, "net/http", "WithContext", "Clone") && isNamed(recvType(obj), "net/http", "Request") {
			return sp.requestCreds(fr, sel.X)
		}
		return sp.requestCredsCall(fr, x, 0)
	}
	return ""
}

// requestCredsCall follows a request built by a function of the package.
func (sp *sharedPool) requestCredsCall(fr *frame, call *ast.CallExpr, idx int) string {
	inner, done := sp.fo.enter(fr, call)
	defer done()
	if inner == nil {
		return ""
	}
	srcs, _ := sp.fo.results(inner, idx, nil)
	for _, s := range srcs {
		what := ""
		sp.fo.follow(s, func(fr *frame, e ast.Expr) { what = sp.requestCreds(fr, e) }, func(fr *frame, c *ast.CallExpr, idx int) {
			what = sp.requestCredsCall(fr, c, idx)
		})
		if what != "" {
			return what
		}
	}
	return ""
}

// setsOn looks for credentials set on the request v, or on the header map v when header is set, in the
// function of fr and the functions of the package it hands v to.
func (sp *sharedPool) setsOn(fr *frame, v *types.Var, header bool) string {
	body := funcBody(fr.fn)
	if fr.decl != nil && fr.caller == nil {
		body = fr.decl.Body
	}
	if body == nil {
		return ""
	}
	isReq := func(e ast.Expr) bool {
		id := identOf(e)
		return !header && id != nil && sp.info.Uses[id] == v
	}
	isHeader := func(e ast.Expr) bool {
		e = unparen(e)
		if id := identOf(e); id != nil {
			return header && sp.info.Uses[id] == v
		}
		sel, ok := e.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Header" && isReq(sel.X) && isHTTPStruct(sp.info.TypeOf(sel.X), "Request")
	}
	// In the function the Do is in, v can be set in a function literal too, so each node is read in the
	// function it's in.
	at := func(n ast.Node) *frame {
		if fr.caller != nil {
			return fr
		}
		return sp.pi.frame(sp.pi.enclosingFunc(n), fr.depth)
	}
	found := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if sp.dead(fr, x) {
				return true
			}
			fr := at(x)
			obj := calleeObj(sp.info, x)
			sel, _ := unparen(x.Fun).(*ast.SelectorExpr)
			switch {
			case sel != nil && isPkgFunc(obj, "net/http", "Set", "Add") && isNamed(recvType(obj), "net/http", "Header") && len(x.Args) == 2 && isHeader(sel.X):
				if name, ok := credHeader(sp.info, x.Args[0]); ok {
					sp.sending = "the " + name + " header"
					if sp.instance(fr, x.Args[1]) {
						found = sp.sending
					}
				}
			case sel != nil && isPkgFunc(obj, "net/http", "SetBasicAuth") && len(x.Args) == 2 && isReq(sel.X):
				sp.sending = "basic auth"
				if sp.instance(fr, x.Args[0]) || sp.instance(fr, x.Args[1]) {
					found = sp.sending
				}
			case sel != nil && isPkgFunc(obj, "net/http", "AddCookie") && len(x.Args) == 1 && isReq(sel.X):
				sp.sending = "a cookie"
				if lit := compositeOf(x.Args[0]); lit != nil {
					if kv, ok := litField(lit, "Value"); ok && sp.instance(fr, kv.Value) {
						found = "a cookie"
					}
				} else if sp.instance(fr, x.Args[0]) {
					found = "a cookie"
				}
			default:
				for i, arg := range x.Args {
					reqArg, headerArg := isReq(arg), isHeader(arg)
					if !reqArg && !headerArg {
						continue
					}
					found = sp.setsInHelper(fr, x, i, headerArg)
					if found != "" {
						break
					}
				}
			}
		case *ast.AssignStmt:
			if x.Tok != token.ASSIGN || len(x.Lhs) != len(x.Rhs) || sp.dead(fr, x) {
				return true
			}
			fr := at(x)
			for i, lhs := range x.Lhs {
				idx, ok := unparen(lhs).(*ast.IndexExpr)
				if !ok || !isHeader(idx.X) || !isNamed(sp.info.TypeOf(idx.X), "net/http", "Header") {
					continue
				}
				name, ok := credHeader(sp.info, idx.Index)
				if !ok {
					continue
				}
				sp.sending = "the " + name + " header"
				values := []ast.Expr{x.Rhs[i]}
				if lit, ok := unparen(x.Rhs[i]).(*ast.CompositeLit); ok {
					values = lit.Elts
				}
				for _, val := range values {
					if sp.instance(fr, val) {
						found = "the " + name + " header"
						return false
					}
				}
			}
		}
		return true
	})
	return found
}

// setsInHelper looks for credentials set by a function of the package that's handed the request, or its
// header map, as argument i.
func (sp *sharedPool) setsInHelper(fr *frame, call *ast.CallExpr, i int, header bool) string {
	inner, done := sp.fo.enter(fr, call)
	defer done()
	if inner == nil {
		return ""
	}
	sig := funcType(sp.info, inner.fn)
	if sig == nil || sig.Variadic() || i >= sig.Params().Len() {
		return ""
	}
	return sp.setsOn(inner, sig.Params().At(i), header)
}

// dead reports whether n is in a branch of a helper that the arguments it was called with rule out:
// `if includeAuth { ... }` called with a constant false.
func (sp *sharedPool) dead(fr *frame, n ast.Node) bool {
	if fr.caller == nil {
		return false
	}
	body := funcBody(fr.fn)
	for child, p := n, sp.pi.parents[n]; p != nil && child != body; child, p = p, sp.pi.parents[p] {
		ifs, ok := p.(*ast.IfStmt)
		if !ok || child != ifs.Body && child != ifs.Else {
			continue
		}
		if val, ok := sp.argBool(fr, ifs.Cond); ok && val != (child == ifs.Body) {
			return true
		}
	}
	return false
}

// argBool evaluates a condition from the constants the helper's bool parameters were called with: a
// parameter, its negation, or && and || with one, like `includeAuth && c.token != ""`.
func (sp *sharedPool) argBool(fr *frame, cond ast.Expr) (val, ok bool) {
	switch x := unparen(cond).(type) {
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			val, ok = sp.argBool(fr, x.X)
			return !val, ok
		}
	case *ast.BinaryExpr:
		if x.Op != token.LAND && x.Op != token.LOR {
			return false, false
		}
		// The side that decides: false for &&, true for ||.
		decides := x.Op == token.LOR
		l, lok := sp.argBool(fr, x.X)
		r, rok := sp.argBool(fr, x.Y)
		switch {
		case lok && l == decides, rok && r == decides:
			return decides, true
		case lok && rok:
			return !decides, true
		}
	case *ast.Ident:
		v, isVar := sp.info.Uses[x].(*types.Var)
		if !isVar || fr.caller == nil {
			return false, false
		}
		if arg, has := fr.args[v]; has {
			// The parameter must keep the argument's value up to the condition.
			if ff := sp.pi.flow(fr.fn); ff != nil {
				if defs, entry, found := ff.reachingAt(v, x); !found || !entry || len(defs) > 0 {
					return false, false
				}
			}
			return constBool(sp.info, arg)
		}
	}
	return false, false
}

// credHeader returns the name of a header set with a constant name that isn't one of the standard
// headers describing the request.
func credHeader(info *types.Info, e ast.Expr) (string, bool) {
	name, ok := constString(info, e)
	if !ok || name == "" || nonCredentialHeaders[textproto.CanonicalMIMEHeaderKey(name)] {
		return "", false
	}
	return name, true
}

// instance reports whether e is per-login state: a field of a struct value that the package sets from
// something other than a constant, directly or through locals, string building and functions of the
// package.
func (sp *sharedPool) instance(fr *frame, e ast.Expr) bool {
	e = unparen(e)
	if tv, ok := sp.info.Types[e]; ok && tv.Value != nil {
		return false
	}
	switch x := e.(type) {
	case *ast.SelectorExpr:
		s, ok := sp.info.Selections[x]
		if !ok || s.Kind() != types.FieldVal {
			return false
		}
		root, _ := rootObj(sp.info, x).(*types.Var)
		if root != nil && isPkgVar(root) {
			return false
		}
		f, ok := s.Obj().(*types.Var)
		if !ok || !sp.setAtRuntime(f) {
			return false
		}
		if sp.instRoot == nil {
			sp.instRoot, sp.instFrame = root, fr
		}
		return true
	case *ast.Ident:
		v, ok := sp.info.Uses[x].(*types.Var)
		if !ok || isPkgVar(v) || fr == nil || fr.fn == nil {
			return false
		}
		srcs, _ := sp.fo.held(fr, v, x, nil)
		if sp.params != nil && fr.caller == nil && fr.fn == fr.decl {
			if i := paramIndex(sp.info, fr.decl, v); i >= 0 && slices.ContainsFunc(srcs, func(s source) bool { return s.unknown && s.node == nil }) {
				sp.params[i] = true
				if sp.paramWhat == "" {
					sp.paramWhat = sp.sending
				}
			}
		}
		return sp.anyInstance(srcs)
	case *ast.StarExpr:
		return sp.instance(fr, x.X)
	case *ast.BinaryExpr:
		return x.Op == token.ADD && (sp.instance(fr, x.X) || sp.instance(fr, x.Y))
	case *ast.CallExpr:
		if arg, ok := conversionArg(sp.info, x); ok {
			return sp.instance(fr, arg)
		}
		obj := calleeObj(sp.info, x)
		switch {
		case isPkgFunc(obj, "fmt", "Sprintf", "Sprint"),
			isPkgFunc(obj, "strings", "Join"),
			isPkgFunc(obj, "strconv", "Itoa", "FormatInt", "FormatUint", "Quote"),
			isPkgFunc(obj, "encoding/base64", "EncodeToString"),
			isPkgFunc(obj, "encoding/hex", "EncodeToString"):
			for _, arg := range x.Args {
				if sp.instance(fr, arg) {
					return true
				}
			}
			return false
		}
		inner, done := sp.fo.enter(fr, x)
		defer done()
		if inner == nil {
			return false
		}
		srcs, _ := sp.fo.results(inner, 0, nil)
		return sp.anyInstance(srcs)
	}
	return false
}

func (sp *sharedPool) anyInstance(srcs []source) bool {
	for _, s := range srcs {
		found := false
		sp.fo.follow(s, func(fr *frame, e ast.Expr) { found = sp.instance(fr, e) }, func(fr *frame, c *ast.CallExpr, idx int) {
			if idx != 0 {
				return
			}
			found = sp.instance(fr, c)
		})
		if found {
			return true
		}
	}
	return false
}

// setAtRuntime reports whether the package, or the field's own package, stores a value in the field that
// isn't a constant, so it can differ between instances. A field that's never set in code, like one decoded
// from config, or only set to constants, is the same for every login as far as can be told.
func (sp *sharedPool) setAtRuntime(f *types.Var) bool {
	if f.Pkg() != nil && f.Pkg() != sp.pass.Pkg && sp.pass.ImportObjectFact(f, new(runtimeFieldFact)) {
		return true
	}
	fw := sp.fields[f]
	if fw == nil {
		return false
	}
	for _, s := range fw.srcs {
		switch {
		case s.zero:
		case s.expr != nil:
			if tv, ok := sp.info.Types[s.expr]; ok && tv.Value != nil {
				continue
			}
			if isNilIdent(sp.info, s.expr) {
				continue
			}
			return true
		default:
			return true
		}
	}
	return false
}

// paramIndex returns the index of v among the parameters of fd, or -1.
func paramIndex(info *types.Info, fd *ast.FuncDecl, v *types.Var) int {
	sig := funcType(info, fd)
	if sig == nil {
		return -1
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if sig.Params().At(i) == v {
			return i
		}
	}
	return -1
}

func isStringType(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}
