package rules

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/typeutil"
)

// NetAnalyzer finds the functions that can reach the network. It follows calls through every package
// the bridge depends on, from source, down to a small set of standard library primitives (HTTP round
// trips, dials and connection reads/writes), and passes what it finds to importers as facts. The error
// rules use it to tell a library error that came from the network apart from an internal one.
var NetAnalyzer = &analysis.Analyzer{
	Name:       "bridgelintnet",
	Doc:        "finds functions that can reach the network (used by the error rules; reports nothing)",
	Run:        runNet,
	ResultType: reflect.TypeOf((*netReach)(nil)),
	FactTypes:  []analysis.Fact{new(netFuncFact), new(netPkgFact)},
}

// maxIfaceRefs caps the unresolved interface calls carried in one fact.
const maxIfaceRefs = 16

// ifaceRef is a call through a method of a named interface.
type ifaceRef struct {
	Pkg, Type, Method string
	Ctx               bool // the call passes a context
}

// netFuncFact records that a function reaches the network, or calls interface methods that no
// implementation visible from its package resolved. Importers that can see more implementations resolve
// them again.
type netFuncFact struct {
	Network bool
	Ifaces  []ifaceRef
	// Direct is set when the function reaches the network through calls it makes itself, not only through
	// callbacks it passes to other functions. Building a client that's handed a dial or handshake func
	// reaches the network only by that route.
	Direct bool
	// Hidden is set when the function makes calls that can't be followed: context-taking calls through
	// func values other than its own parameters or interfaces nothing visible implements, or reads and
	// writes on a buffered connection kept in a struct field. Protocol libraries reach their connection that way (a websocket writing
	// through a bufio.Writer, an MTProto client invoking through a chain of func values).
	Hidden bool
}

func (*netFuncFact) AFact() {}

func (f *netFuncFact) String() string {
	if f.Network {
		if f.Direct {
			return "network,direct"
		}
		return "network"
	}
	var parts []string
	if f.Hidden {
		parts = append(parts, "hidden")
	}
	for _, r := range f.Ifaces {
		parts = append(parts, "iface="+r.Pkg+"."+r.Type+"."+r.Method)
	}
	return strings.Join(parts, ",")
}

// netPkgFact records that a package, or a package it imports, has functions that reach the network: it's
// a network library, and its exported error values are network library errors.
type netPkgFact struct{ Network bool }

func (*netPkgFact) AFact()         {}
func (*netPkgFact) String() string { return "network" }

type netReach struct {
	pass  *analysis.Pass
	cfg   *Config
	local map[*types.Func]bool
	// direct holds the local functions that reach the network through their own calls (netFuncFact.Direct).
	direct  map[*types.Func]bool
	pkgs    map[string]*types.Package
	impls   []*types.Func // methods of concrete types, here or in dependencies, that reach the network
	ifaces  map[ifaceRef]bool
	network bool // the package is a network library
	hidden  map[*types.Func]bool
	// unresolved holds the interface calls each local function that doesn't reach the network makes,
	// directly or through local callees, that no visible implementation resolved.
	unresolved map[*types.Func]map[ifaceRef]bool
	implCache  map[ifaceRef]bool
	// mu guards the caches: the error analyzers share the result and run concurrently.
	mu sync.Mutex
}

func runNet(pass *analysis.Pass) (any, error) {
	r := &netReach{
		pass:   pass,
		cfg:    ConfigFor(pass),
		local:  map[*types.Func]bool{},
		direct: map[*types.Func]bool{},
		pkgs:   map[string]*types.Package{},
		ifaces: map[ifaceRef]bool{},
		hidden: map[*types.Func]bool{},

		implCache: map[ifaceRef]bool{},
	}
	if pass.TypesInfo == nil || notFollowed(pass.Pkg.Path()) {
		return r, nil
	}
	var walk func(p *types.Package)
	walk = func(p *types.Package) {
		if r.pkgs[p.Path()] != nil {
			return
		}
		r.pkgs[p.Path()] = p
		for _, imp := range p.Imports() {
			walk(imp)
		}
	}
	walk(pass.Pkg)
	for _, of := range pass.AllObjectFacts() {
		f, ok := of.Object.(*types.Func)
		if fact, isNet := of.Fact.(*netFuncFact); ok && isNet && fact.Network && isConcreteMethod(f) {
			r.impls = append(r.impls, f)
		}
	}

	pi := infoFor(pass)
	type node struct {
		obj        *types.Func
		callees    []*types.Func
		refs       map[ifaceRef]bool
		directRefs map[ifaceRef]bool
	}
	nodes := map[*types.Func]*node{}
	callers := map[*types.Func][]*types.Func{}
	directCallers := map[*types.Func][]*types.Func{}
	for obj, fd := range pi.decls {
		n := &node{obj: obj, refs: map[ifaceRef]bool{}, directRefs: map[ifaceRef]bool{}}
		nodes[obj] = n
		// direct is false for callbacks: functions passed by name and calls inside function literals passed
		// as arguments.
		visit := func(f *types.Func, call *ast.CallExpr, direct bool) {
			f = f.Origin()
			if pi.decls[f] != nil {
				n.callees = append(n.callees, f)
				callers[f] = append(callers[f], obj)
				if direct {
					directCallers[f] = append(directCallers[f], obj)
				}
				return
			}
			if isNetworkPrimitive(f) {
				r.local[obj] = true
				if direct {
					r.direct[obj] = true
				}
				return
			}
			if ref, ok := r.ifaceRefOf(f); ok {
				ref.Ctx = passesContext(pass.TypesInfo, call)
				n.refs[ref] = true
				if direct {
					n.directRefs[ref] = true
				}
				return
			}
			network, directNet, refs, hidden := r.imported(f)
			if network {
				r.local[obj] = true
			}
			if directNet && direct {
				r.direct[obj] = true
			}
			if hidden {
				r.hidden[obj] = true
			}
			for _, ref := range refs {
				n.refs[ref] = true
				if direct {
					n.directRefs[ref] = true
				}
			}
		}
		// A function's own func parameters are followed where they're passed in, so calling one isn't a
		// call that can't be followed.
		params := map[types.Object]bool{}
		for p := range obj.Type().(*types.Signature).Params().Variables() {
			params[p] = true
		}
		// Function literals count as part of the function only when they're called right away or passed
		// to a call as a callback; one that's stored or returned runs later, if at all.
		calledLits := map[*ast.FuncLit]bool{}
		callbackLits := map[*ast.FuncLit]bool{}
		received := receivedChans(pass.TypesInfo, fd.Body)
		var stack []ast.Node
		callbackDepth := 0
		inspect := func(an ast.Node) bool {
			switch an := an.(type) {
			case *ast.GoStmt:
				// Errors from goroutines a function starts can't be returned by it, unless the goroutine
				// sends them to a channel the function waits on.
				if lit := asFuncLit(an.Call.Fun); lit != nil && sendsTo(pass.TypesInfo, lit.Body, received) {
					return true
				}
				return false
			case *ast.FuncLit:
				return calledLits[an]
			}
			call, ok := an.(*ast.CallExpr)
			if !ok {
				return true
			}
			if lit, ok := unparen(call.Fun).(*ast.FuncLit); ok {
				calledLits[lit] = true
			}
			// Callbacks run as part of the call: functions and methods passed by name count as called, and
			// func values from anywhere but the parameters can't be followed.
			for _, arg := range call.Args {
				if lit := asFuncLit(arg); lit != nil {
					calledLits[lit] = true
					callbackLits[lit] = true
				} else if f := funcRef(pass.TypesInfo, arg); f != nil {
					visit(f, call, false)
				} else if isFuncValue(pass.TypesInfo, arg) && !params[usedObj(pass.TypesInfo, arg)] && passesContext(pass.TypesInfo, call) {
					r.hidden[obj] = true
				}
			}
			callee := typeutil.Callee(pass.TypesInfo, call)
			f, ok := callee.(*types.Func)
			if !ok {
				_, builtin := callee.(*types.Builtin)
				if _, conversion := conversionArg(pass.TypesInfo, call); !builtin && !conversion && asFuncLit(call.Fun) == nil && !params[callee] && passesContext(pass.TypesInfo, call) {
					r.hidden[obj] = true
				}
				return true
			}
			if isBufferedConnIO(f, call) {
				r.hidden[obj] = true
			}
			visit(f, call, callbackDepth == 0)
			return true
		}
		ast.Inspect(fd.Body, func(an ast.Node) bool {
			if an == nil {
				if lit, ok := stack[len(stack)-1].(*ast.FuncLit); ok && callbackLits[lit] {
					callbackDepth--
				}
				stack = stack[:len(stack)-1]
				return true
			}
			if !inspect(an) {
				return false
			}
			stack = append(stack, an)
			if lit, ok := an.(*ast.FuncLit); ok && callbackLits[lit] {
				callbackDepth++
			}
			return true
		})
	}

	// Mark callers of network functions, then resolve interface calls against the methods found so far,
	// until nothing changes. Direct reach follows only direct calls, among the functions that reach the
	// network at all, and interface calls resolve as they do for any reach.
	spread := func(marked, among map[*types.Func]bool, callers map[*types.Func][]*types.Func, refs func(*node) map[ifaceRef]bool) {
		work := slices.Collect(maps.Keys(marked))
		for {
			markCallers(marked, callers, work)
			work = work[:0]
			for obj, n := range nodes {
				if marked[obj] || among != nil && !among[obj] {
					continue
				}
				for ref := range refs(n) {
					if r.resolve(ref) {
						marked[obj] = true
						work = append(work, obj)
						break
					}
				}
			}
			if len(work) == 0 {
				return
			}
		}
	}
	spread(r.local, nil, callers, func(n *node) map[ifaceRef]bool { return n.refs })
	spread(r.direct, r.local, directCallers, func(n *node) map[ifaceRef]bool { return n.directRefs })
	markCallers(r.hidden, callers, slices.Collect(maps.Keys(r.hidden)))

	// Functions that don't reach the network carry the interface calls they and their callees make that
	// are still unresolved.
	unresolved := map[*types.Func]map[ifaceRef]bool{}
	r.unresolved = unresolved
	var work []*types.Func
	for obj, n := range nodes {
		if r.local[obj] {
			r.network = true
			continue
		}
		direct := maps.Clone(n.refs)
		maps.DeleteFunc(direct, func(ref ifaceRef, _ bool) bool { return r.resolve(ref) })
		set := map[ifaceRef]bool{}
		addRefs(set, direct)
		unresolved[obj] = set
		if len(set) > 0 {
			work = append(work, obj)
		}
	}
	toCallers(callers, work, func(caller, callee *types.Func) bool {
		set := unresolved[caller]
		return set != nil && addRefs(set, unresolved[callee])
	})

	for obj := range nodes {
		if r.local[obj] {
			pass.ExportObjectFact(obj, &netFuncFact{Network: true, Direct: r.direct[obj]})
		} else if refs := unresolved[obj]; len(refs) > 0 || r.hidden[obj] {
			pass.ExportObjectFact(obj, &netFuncFact{Hidden: r.hidden[obj], Ifaces: sortedRefs(refs)})
		}
	}
	r.network = r.network || slices.ContainsFunc(pass.Pkg.Imports(), r.pkgReaches)
	if r.network {
		pass.ExportPackageFact(&netPkgFact{Network: true})
	}
	return r, nil
}

// addRefs adds refs to set, keeping the maxIfaceRefs that sort first so the result doesn't depend on the
// order refs arrive in, and reports whether set changed.
func addRefs(set, refs map[ifaceRef]bool) bool {
	var added []ifaceRef
	for ref := range refs {
		if !set[ref] {
			set[ref] = true
			added = append(added, ref)
		}
	}
	if len(set) > maxIfaceRefs {
		for _, ref := range sortedRefs(set)[maxIfaceRefs:] {
			delete(set, ref)
		}
	}
	for _, ref := range added {
		if set[ref] {
			return true
		}
	}
	return false
}

// sortedRefs orders refs with context-taking calls first, since only those can make a call hidden.
func sortedRefs(refs map[ifaceRef]bool) []ifaceRef {
	return slices.SortedFunc(maps.Keys(refs), func(a, b ifaceRef) int {
		if a.Ctx != b.Ctx {
			if a.Ctx {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Pkg+"."+a.Type+"."+a.Method, b.Pkg+"."+b.Type+"."+b.Method)
	})
}

// reach reports whether calling f can reach the network, or with direct set, whether it does through calls
// f makes itself, not only through callbacks it hands to other functions.
func (r *netReach) reach(f *types.Func, direct bool) bool {
	if r == nil || f == nil || f.Pkg() == nil {
		return false
	}
	f = f.Origin()
	if isNetworkPrimitive(f) {
		return true
	}
	if ref, ok := r.ifaceRefOf(f); ok {
		return r.resolve(ref)
	}
	if f.Pkg() == r.pass.Pkg {
		return direct && r.direct[f] || !direct && r.local[f]
	}
	network, directNet, refs, _ := r.imported(f)
	return direct && directNet || !direct && network || slices.ContainsFunc(refs, r.resolve)
}

// mightReach reports whether calling f can reach the network, or might: f takes a context, makes calls
// that can't be followed, and belongs to a network library or the module being linted. Libraries that
// keep a persistent connection write to it through io interfaces, func values and goroutines, so
// following alone misses most of them.
func (r *netReach) mightReach(f *types.Func, inModule bool) bool {
	if r.reach(f, false) {
		return true
	}
	if r == nil || f == nil || f.Pkg() == nil {
		return false
	}
	f = f.Origin()
	if !hasParam(f.Type().(*types.Signature), isContext) || !inModule && !r.pkgReaches(f.Pkg()) {
		return false
	}
	return r.isHidden(f)
}

// isHidden reports whether f makes calls that can't be followed, or interface calls that nothing
// visible from this package resolved.
func (r *netReach) isHidden(f *types.Func) bool {
	if ref, ok := r.ifaceRefOf(f); ok {
		return !r.bridgeIface(ref) && !r.implemented(ref)
	}
	hidden, refs := r.hidden[f], slices.Collect(maps.Keys(r.unresolved[f]))
	if f.Pkg() != r.pass.Pkg {
		_, _, refs, hidden = r.imported(f)
	}
	return hidden || slices.ContainsFunc(refs, r.hiddenRef)
}

// hiddenRef reports whether ref is a context-taking interface call that can't be followed: nothing
// visible from this package implements the interface.
func (r *netReach) hiddenRef(ref ifaceRef) bool {
	return ref.Ctx && !r.bridgeIface(ref) && !r.resolve(ref) && !r.implemented(ref)
}

// bridgeIface reports whether ref's interface is declared in a bridge package, one that imports bridgev2.
// A bridge's own interfaces are seams like stores and mocks wired up elsewhere, not a network library's
// transport, so an implementation that can't be seen doesn't make the call a network one.
func (r *netReach) bridgeIface(ref ifaceRef) bool {
	pkg := r.pkgs[ref.Pkg]
	return pkg != nil && isBridgePkg(pkg)
}

// implemented reports whether any named type visible from this package implements ref's interface.
// If some do and none of them reach the network, the call is known not to.
func (r *netReach) implemented(ref ifaceRef) bool {
	r.mu.Lock()
	v, ok := r.implCache[ref]
	r.mu.Unlock()
	if ok {
		return v
	}
	iface := ifaceIn(r.pkgs[ref.Pkg], ref.Type)
	found := false
	if iface != nil {
	search:
		for _, pkg := range r.pkgs {
			scope := pkg.Scope()
			for _, name := range scope.Names() {
				tn, ok := scope.Lookup(name).(*types.TypeName)
				if !ok || tn.IsAlias() {
					continue
				}
				if _, isIface := tn.Type().Underlying().(*types.Interface); isIface {
					continue
				}
				if types.Implements(types.NewPointer(tn.Type()), iface) {
					found = true
					break search
				}
			}
		}
	}
	r.mu.Lock()
	r.implCache[ref] = found
	r.mu.Unlock()
	return found
}

// pkgReaches reports whether a package is a network library: it, or a package it imports, has
// functions that reach the network.
func (r *netReach) pkgReaches(pkg *types.Package) bool {
	if r == nil || pkg == nil {
		return false
	}
	if pkg == r.pass.Pkg {
		return r.network
	}
	switch pkg.Path() {
	case "net", "net/http", "crypto/tls":
		return true
	}
	if r.configured(pkg.Path()) {
		return true
	}
	if notFollowed(pkg.Path()) {
		return false
	}
	var fact netPkgFact
	return r.pass.ImportPackageFact(pkg, &fact)
}

// imported looks up a function from another package.
func (r *netReach) imported(f *types.Func) (network, direct bool, refs []ifaceRef, hidden bool) {
	if f.Pkg() == nil {
		return false, false, nil, false
	}
	path := f.Pkg().Path()
	if isNetworkPrimitive(f) || r.configured(path) {
		return true, true, nil, false
	}
	if notFollowed(path) {
		return false, false, nil, false
	}
	var fact netFuncFact
	if !r.pass.ImportObjectFact(f, &fact) {
		return false, false, nil, false
	}
	return fact.Network, fact.Direct, fact.Ifaces, fact.Hidden
}

func (r *netReach) configured(path string) bool {
	for _, prefix := range r.cfg.NetworkPackages {
		prefix = strings.TrimSuffix(prefix, "/...")
		if pathWithin(path, prefix) {
			return true
		}
	}
	return false
}

// ifaceRefOf returns the interface method f is, if it's a method of a named interface in a package that
// is followed. Calls through standard library interfaces (io.Writer and the like) aren't resolved: almost
// every type implements them, and the network ones are covered by the primitives.
func (r *netReach) ifaceRefOf(f *types.Func) (ifaceRef, bool) {
	sig, ok := f.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return ifaceRef{}, false
	}
	named, ok := types.Unalias(sig.Recv().Type()).(*types.Named)
	if !ok {
		return ifaceRef{}, false
	}
	if _, ok := named.Underlying().(*types.Interface); !ok || named.Obj().Pkg() == nil {
		return ifaceRef{}, false
	}
	path := named.Obj().Pkg().Path()
	if notFollowed(path) {
		return ifaceRef{}, false
	}
	return ifaceRef{Pkg: path, Type: named.Obj().Name(), Method: f.Name()}, true
}

// resolve reports whether any method visible from this package that implements ref reaches the network.
func (r *netReach) resolve(ref ifaceRef) bool {
	r.mu.Lock()
	known := r.ifaces[ref]
	r.mu.Unlock()
	if known {
		return true
	}
	iface := ifaceIn(r.pkgs[ref.Pkg], ref.Type)
	if iface == nil {
		return false
	}
	check := func(m *types.Func) bool {
		if m.Name() != ref.Method {
			return false
		}
		recv := m.Type().(*types.Signature).Recv().Type()
		if ptr, ok := recv.(*types.Pointer); ok {
			recv = ptr.Elem()
		}
		return types.Implements(types.NewPointer(recv), iface)
	}
	found := false
	for _, m := range r.impls {
		if check(m) {
			found = true
			break
		}
	}
	if !found {
		for m, network := range r.local {
			if network && isConcreteMethod(m) && check(m) {
				found = true
				break
			}
		}
	}
	if found {
		r.mu.Lock()
		r.ifaces[ref] = true
		r.mu.Unlock()
	}
	return found
}

func isConcreteMethod(f *types.Func) bool {
	recv := recvType(f)
	return recv != nil && !types.IsInterface(recv)
}

// notFollowed reports whether calls into this package aren't followed: the standard library (whose
// network entry points are matched directly by isNetworkPrimitive), bridgev2, whose errors come from the
// bridge's own homeserver rather than the remote network, and go.mau.fi/util (database helpers and the
// like). Standard library paths are the ones without a dot in the first element.
func notFollowed(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	if !strings.Contains(first, ".") {
		return true
	}
	return pathWithin(path, pathBridgev2) || pathWithin(path, "go.mau.fi/util")
}

// isNetworkPrimitive matches the standard library calls that do network I/O: an HTTP round trip, a dial,
// or a read or write on a connection.
func isNetworkPrimitive(f *types.Func) bool {
	if f.Pkg() == nil {
		return false
	}
	if isHTTPRoundTrip(f) {
		return true
	}
	name := f.Name()
	switch f.Pkg().Path() {
	case "net/http":
		return isHTTPClientCall(f)
	case "net", "crypto/tls":
		return strings.HasPrefix(name, "Dial") || recvType(f) != nil && (strings.HasPrefix(name, "Read") || strings.HasPrefix(name, "Write") || name == "Handshake" || name == "HandshakeContext")
	}
	return false
}

func asFuncLit(e ast.Expr) *ast.FuncLit {
	lit, _ := unparen(e).(*ast.FuncLit)
	return lit
}

// funcRef returns the function or method e names without calling it, like c.send in retry(ctx, c.send).
func funcRef(info *types.Info, e ast.Expr) *types.Func {
	f, _ := usedObj(info, e).(*types.Func)
	return f
}

func isFuncValue(info *types.Info, e ast.Expr) bool {
	t := info.TypeOf(e)
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Signature)
	return ok
}

// isBufferedConnIO matches a read or write on a bufio.Reader or Writer kept in a struct field, which is
// how websocket and other framing libraries talk to their connection.
func isBufferedConnIO(f *types.Func, call *ast.CallExpr) bool {
	if f.Pkg() == nil || f.Pkg().Path() != "bufio" || recvType(f) == nil {
		return false
	}
	sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if _, ok := unparen(sel.X).(*ast.SelectorExpr); !ok {
		return false
	}
	name := f.Name()
	return strings.HasPrefix(name, "Read") || strings.HasPrefix(name, "Write") || name == "Flush" || name == "Peek"
}

func passesContext(info *types.Info, call *ast.CallExpr) bool {
	return slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return isContext(info.TypeOf(arg)) })
}

// receivedChans returns the channel variables body receives from.
func receivedChans(info *types.Info, body *ast.BlockStmt) map[types.Object]bool {
	out := map[types.Object]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if u, ok := n.(*ast.UnaryExpr); ok && u.Op == token.ARROW {
			if id, ok := unparen(u.X).(*ast.Ident); ok && info.Uses[id] != nil {
				out[info.Uses[id]] = true
			}
		}
		return true
	})
	return out
}

// sendsTo reports whether body sends on one of chans.
func sendsTo(info *types.Info, body *ast.BlockStmt, chans map[types.Object]bool) bool {
	return anyNode(body, func(n ast.Node) bool {
		send, ok := n.(*ast.SendStmt)
		return ok && chans[usedObj(info, send.Chan)]
	})
}

// toCallers passes what each of work has on to its callers, and theirs: add reports whether the caller
// changed.
func toCallers(callers map[*types.Func][]*types.Func, work []*types.Func, add func(caller, callee *types.Func) bool) {
	work = slices.Clone(work)
	for len(work) > 0 {
		f := work[len(work)-1]
		work = work[:len(work)-1]
		for _, caller := range callers[f] {
			if add(caller, f) {
				work = append(work, caller)
			}
		}
	}
}

// markCallers adds to marked the functions that call one of from, and their callers.
func markCallers(marked map[*types.Func]bool, callers map[*types.Func][]*types.Func, from []*types.Func) {
	toCallers(callers, from, func(caller, _ *types.Func) bool {
		if marked[caller] {
			return false
		}
		marked[caller] = true
		return true
	})
}
