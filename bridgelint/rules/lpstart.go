package rules

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"sort"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/cfg"
	"golang.org/x/tools/go/types/typeutil"
)

// startMethods maps the bridgev2 methods that start a login process to the interface that declares them.
var startMethods = map[string]string{
	"Start":             "LoginProcess",
	"StartWithOverride": "LoginProcessWithOverride",
	"StartWithParams":   "LoginProcessWithParams",
}

// remoteStepTypes are the step types whose content comes from the remote network, like a QR code, a
// pairing code or a WebAuthn challenge, so the first step can't be shown without a request.
var remoteStepTypes = []string{"LoginStepTypeDisplayAndWait", "LoginStepTypeWebAuthn"}

// stepClass is a set of the kinds of login step a value can hold.
type stepClass uint8

const (
	// stepLocal is a step of a known type the bridge can build without the network: a form, a cookie
	// request or a completed login.
	stepLocal stepClass = 1 << iota
	// stepRemote is a display-and-wait or WebAuthn step.
	stepRemote
	// stepUnknown is a step from another package, a field or a parameter.
	stepUnknown
)

// stepWitness is a path through a start method that reaches the network and then returns a local step.
type stepWitness struct {
	net     *ast.CallExpr
	ret     ast.Node
	typ     string
	via     *types.Func // the same-package function the path continues into, if not the method itself
	netFunc *types.Func // the function the network call is made in
}

type stepSummary struct {
	may stepClass
	// after holds the kinds of step returned on a path that has reached the network.
	after   stepClass
	witness *stepWitness
}

// stepValue is what a returned expression can hold.
type stepValue struct {
	cls       stepClass
	after     stepClass
	witness   *stepWitness
	origin    ast.Node // where the first local step is built
	typ       string
	producers map[*ast.CallExpr]bool
}

func (v *stepValue) add(o stepValue) {
	if o.cls&stepLocal != 0 && v.origin == nil {
		v.origin, v.typ = o.origin, o.typ
	}
	v.cls |= o.cls
	v.after |= o.after
	if v.witness == nil {
		v.witness = o.witness
	}
	for c := range o.producers {
		if v.producers == nil {
			v.producers = map[*ast.CallExpr]bool{}
		}
		v.producers[c] = true
	}
}

// startFlow implements LP013: a login process's start method must not reach the network before it returns
// a step the bridge could have built on its own. Clients call Start to show the first step of a flow,
// possibly next to other flows the user may pick instead, so work that needs the network belongs in
// SubmitUserInput, SubmitCookies or Wait. A first step whose content comes from the remote network (a QR
// or pairing code to display, a WebAuthn challenge) is exempt, decided by the path: what's checked is
// the step returned after the network call, not the steps the type can return elsewhere.
type startFlow struct {
	pass       *analysis.Pass
	pi         *pkgInfo
	info       *types.Info
	net        *netReach
	remote     map[string]bool
	local      map[string]bool
	summaries  map[*types.Func]*stepSummary
	inProgress map[*types.Func]bool
	// pkgVarInit holds the initial value of package-level variables that are never assigned elsewhere.
	pkgVarInit map[types.Object]ast.Expr
}

func newStartFlow(pass *analysis.Pass, pi *pkgInfo) *startFlow {
	net := netOf(pass)
	if pi.bridgev2 == nil || net == nil {
		return nil
	}
	sf := &startFlow{
		pass:       pass,
		pi:         pi,
		info:       pass.TypesInfo,
		net:        net,
		remote:     map[string]bool{},
		local:      map[string]bool{},
		summaries:  map[*types.Func]*stepSummary{},
		inProgress: map[*types.Func]bool{},
		pkgVarInit: map[types.Object]ast.Expr{},
	}
	for _, name := range remoteStepTypes {
		if c, ok := pi.bridgev2.Scope().Lookup(name).(*types.Const); ok {
			if s, ok := constStringValue(c); ok {
				sf.remote[s] = true
			}
		}
	}
	if len(sf.remote) == 0 {
		return nil
	}
	for _, name := range pi.bridgev2.Scope().Names() {
		c, ok := pi.bridgev2.Scope().Lookup(name).(*types.Const)
		if !ok || !isNamed(c.Type(), pathBridgev2, "LoginStepType") {
			continue
		}
		if s, ok := constStringValue(c); ok && !sf.remote[s] {
			sf.local[s] = true
		}
	}
	sf.collectPkgVars()
	return sf
}

func constStringValue(c *types.Const) (string, bool) {
	if c.Val() == nil || c.Val().Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(c.Val()), true
}

func (sf *startFlow) collectPkgVars() {
	assigned := map[types.Object]bool{}
	for _, f := range sf.pass.Files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				if len(vs.Values) != len(vs.Names) {
					continue
				}
				for i, name := range vs.Names {
					if obj := sf.info.Defs[name]; obj != nil {
						sf.pkgVarInit[obj] = vs.Values[i]
					}
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if obj := rootObj(sf.info, lhs); obj != nil {
						assigned[obj] = true
					}
				}
			case *ast.UnaryExpr:
				if x.Op == token.AND {
					if obj := rootObj(sf.info, x.X); obj != nil {
						assigned[obj] = true
					}
				}
			case *ast.IncDecStmt:
				if obj := rootObj(sf.info, x.X); obj != nil {
					assigned[obj] = true
				}
			}
			return true
		})
	}
	for obj := range assigned {
		delete(sf.pkgVarInit, obj)
	}
}

// rootObj returns the variable at the root of an assignable expression: v in v, v.Type or v[i].
func rootObj(info *types.Info, e ast.Expr) types.Object {
	for {
		switch x := unparen(e).(type) {
		case *ast.Ident:
			return info.Uses[x]
		case *ast.SelectorExpr:
			if _, isPkg := info.Uses[identOf(x.X)].(*types.PkgName); isPkg {
				return info.Uses[x.Sel]
			}
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		default:
			return nil
		}
	}
}

func identOf(e ast.Expr) *ast.Ident {
	id, _ := unparen(e).(*ast.Ident)
	return id
}

func (sf *startFlow) check() {
	type candidate struct {
		fd  *ast.FuncDecl
		obj *types.Func
		sum *stepSummary
	}
	var cands []candidate
	isCand := map[*types.Func]bool{}
	for _, fd := range sf.pi.declsInOrder() {
		if isTestFile(sf.pass, fd) {
			continue
		}
		obj, ok := sf.info.Defs[fd.Name].(*types.Func)
		if !ok {
			continue
		}
		sig := obj.Type().(*types.Signature)
		ifaceName, ok := startMethods[obj.Name()]
		if !ok || sig.Recv() == nil {
			continue
		}
		iface := sf.pi.lookupIface(ifaceName)
		if iface == nil || !implements(sig.Recv().Type(), iface) {
			continue
		}
		cands = append(cands, candidate{fd: fd, obj: obj})
		isCand[obj] = true
	}
	for i := range cands {
		cands[i].sum = sf.summary(cands[i].obj)
	}
	reported := map[[2]token.Pos]bool{}
	for _, c := range cands {
		w := c.sum.witness
		if c.sum.after&stepLocal == 0 || w == nil {
			continue
		}
		// A start method that hands off to another one that's reported is covered by that report.
		if w.via != nil && isCand[w.via] {
			continue
		}
		key := [2]token.Pos{w.net.Pos(), w.ret.Pos()}
		if reported[key] {
			continue
		}
		reported[key] = true
		where := ""
		if w.netFunc != nil && w.netFunc != c.obj {
			where = " in " + w.netFunc.Name()
		}
		report(sf.pass, c.fd.Name, LP013, fmt.Sprintf(
			"%s reaches the network (%s at %s%s) and then returns a %s step (%s); clients call Start to show a flow's first step, so build that step without the network and make the request in SubmitUserInput, SubmitCookies or Wait",
			c.obj.Name(), callName(sf.pass, w.net), shortPos(sf.pass.Fset, w.net), where, w.typ, shortPos(sf.pass.Fset, w.ret)))
	}
}

func callName(pass *analysis.Pass, call *ast.CallExpr) string {
	if s := nodeText(pass, call.Fun); s != "" && len(s) <= 60 {
		return s
	}
	if f, ok := typeutil.Callee(pass.TypesInfo, call).(*types.Func); ok {
		return f.Name()
	}
	return "call"
}

// stepResultIndex returns the index of sig's *LoginStep result, or -1.
func stepResultIndex(sig *types.Signature) int {
	for i := 0; i < sig.Results().Len(); i++ {
		t := sig.Results().At(i).Type()
		if p, ok := t.(*types.Pointer); ok && isNamed(p.Elem(), pathBridgev2, "LoginStep") {
			return i
		}
	}
	return -1
}

// netNode is a network call at a position in the control flow graph.
type netNode struct {
	block *cfg.Block
	index int
	call  *ast.CallExpr
}

func (sf *startFlow) summary(f *types.Func) *stepSummary {
	f = f.Origin()
	if s, ok := sf.summaries[f]; ok {
		return s
	}
	if sf.inProgress[f] {
		return &stepSummary{may: stepUnknown}
	}
	fd := sf.pi.decls[f]
	sig := f.Type().(*types.Signature)
	idx := stepResultIndex(sig)
	if fd == nil || fd.Body == nil || idx < 0 {
		return &stepSummary{may: stepUnknown}
	}
	sf.inProgress[f] = true
	defer delete(sf.inProgress, f)

	s := &stepSummary{}
	g := cfg.New(fd.Body, func(*ast.CallExpr) bool { return true })
	var nets []netNode
	type retNode struct {
		block *cfg.Block
		index int
		ret   *ast.ReturnStmt
	}
	var rets []retNode
	for _, b := range g.Blocks {
		if !b.Live {
			continue
		}
		for i, n := range b.Nodes {
			for _, call := range sf.netCalls(n) {
				nets = append(nets, netNode{block: b, index: i, call: call})
			}
			if ret, ok := n.(*ast.ReturnStmt); ok {
				rets = append(rets, retNode{block: b, index: i, ret: ret})
			}
		}
	}
	reach := map[*cfg.Block]map[*cfg.Block]bool{}
	reachable := func(from, to *cfg.Block) bool {
		set, ok := reach[from]
		if !ok {
			set = map[*cfg.Block]bool{}
			work := append([]*cfg.Block(nil), from.Succs...)
			for len(work) > 0 {
				b := work[len(work)-1]
				work = work[:len(work)-1]
				if set[b] {
					continue
				}
				set[b] = true
				work = append(work, b.Succs...)
			}
			reach[from] = set
		}
		return set[to]
	}
	sort.Slice(nets, func(i, j int) bool { return nets[i].call.Pos() < nets[j].call.Pos() })
	sort.Slice(rets, func(i, j int) bool { return rets[i].ret.Pos() < rets[j].ret.Pos() })
	for _, r := range rets {
		v := sf.returnedStep(fd, sig, idx, r.ret)
		s.may |= v.cls
		s.after |= v.after
		if v.witness != nil && betterWitness(s.witness, v.witness) {
			w := *v.witness
			s.witness = &w
		}
		var before *ast.CallExpr
		for _, n := range nets {
			if v.producers[n.call] {
				continue
			}
			if n.block == r.block && n.index <= r.index || reachable(n.block, r.block) {
				before = n.call
				break
			}
		}
		if before == nil {
			continue
		}
		s.after |= v.cls
		if v.cls&stepLocal != 0 && v.origin != nil {
			if w := (&stepWitness{net: before, ret: v.origin, typ: v.typ, netFunc: f}); betterWitness(s.witness, w) {
				s.witness = w
			}
		}
	}
	sf.summaries[f] = s
	return s
}

// betterWitness reports whether w makes a clearer report than old: a path in the method itself over one
// through a helper it returns from, and a form or cookie request over a completed login.
func betterWitness(old, w *stepWitness) bool {
	if old == nil {
		return true
	}
	if (old.via == nil) != (w.via == nil) {
		return w.via == nil
	}
	return old.typ == "complete" && w.typ != "complete"
}

// returnedStep follows the step a return statement returns.
func (sf *startFlow) returnedStep(fd *ast.FuncDecl, sig *types.Signature, idx int, ret *ast.ReturnStmt) stepValue {
	switch {
	case len(ret.Results) == 0:
		res := sig.Results().At(idx)
		if res.Name() == "" {
			return stepValue{cls: stepUnknown}
		}
		return sf.varStep(fd, res, map[types.Object]bool{})
	case len(ret.Results) == sig.Results().Len():
		return sf.exprStep(fd, ret.Results[idx], map[types.Object]bool{})
	case len(ret.Results) == 1:
		if call, ok := unparen(ret.Results[0]).(*ast.CallExpr); ok {
			return sf.callStep(fd, call, idx)
		}
	}
	return stepValue{cls: stepUnknown}
}

func (sf *startFlow) exprStep(fd *ast.FuncDecl, e ast.Expr, visiting map[types.Object]bool) stepValue {
	e = unparen(e)
	switch x := e.(type) {
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return sf.exprStep(fd, x.X, visiting)
		}
	case *ast.CompositeLit:
		if isNamed(sf.info.TypeOf(x), pathBridgev2, "LoginStep") {
			return sf.litStep(x)
		}
	case *ast.CallExpr:
		if sf.info.Types[x.Fun].IsType() {
			break
		}
		return sf.callStep(fd, x, 0)
	case *ast.Ident:
		if x.Name == "nil" && sf.info.Uses[x] == types.Universe.Lookup("nil") {
			return stepValue{}
		}
		if obj, ok := sf.info.Uses[x].(*types.Var); ok {
			return sf.varStep(fd, obj, visiting)
		}
	case *ast.SelectorExpr:
		if obj, ok := sf.info.Uses[x.Sel].(*types.Var); ok && !obj.IsField() {
			return sf.varStep(fd, obj, visiting)
		}
	}
	return stepValue{cls: stepUnknown}
}

// litStep classifies a LoginStep literal by its Type.
func (sf *startFlow) litStep(lit *ast.CompositeLit) stepValue {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); !ok || key.Name != "Type" {
			continue
		}
		typ, ok := constString(sf.info, kv.Value)
		switch {
		case !ok:
			return stepValue{cls: stepUnknown}
		case sf.remote[typ]:
			return stepValue{cls: stepRemote}
		case sf.local[typ]:
			return stepValue{cls: stepLocal, origin: lit, typ: typ}
		}
		return stepValue{cls: stepUnknown}
	}
	return stepValue{cls: stepUnknown}
}

// callStep follows the step result of a call to a same-package function; idx is the result the caller
// uses, which must be the function's step result.
func (sf *startFlow) callStep(fd *ast.FuncDecl, call *ast.CallExpr, idx int) stepValue {
	v := stepValue{producers: map[*ast.CallExpr]bool{call: true}}
	f, ok := typeutil.Callee(sf.info, call).(*types.Func)
	if !ok || sf.pi.decls[f.Origin()] == nil {
		v.cls = stepUnknown
		return v
	}
	sig := f.Type().(*types.Signature)
	if stepResultIndex(sig) != idx {
		v.cls = stepUnknown
		return v
	}
	s := sf.summary(f)
	v.cls = s.may
	v.after = s.after
	if s.witness != nil {
		w := *s.witness
		w.via = f.Origin()
		v.witness = &w
	}
	if s.may&stepLocal != 0 {
		// The first local step the helper returns stands for all of them.
		if s.witness != nil {
			v.origin, v.typ = s.witness.ret, s.witness.typ
		} else if o, typ := sf.firstLocal(f); o != nil {
			v.origin, v.typ = o, typ
		}
	}
	return v
}

// firstLocal finds a local step literal a helper returns, for pointing at it in a report.
func (sf *startFlow) firstLocal(f *types.Func) (ast.Node, string) {
	fd := sf.pi.decls[f.Origin()]
	if fd == nil {
		return nil, ""
	}
	sig := f.Type().(*types.Signature)
	idx := stepResultIndex(sig)
	var origin ast.Node
	var typ string
	inspectFunc(fd.Body, func(n ast.Node) bool {
		if origin != nil {
			return false
		}
		if ret, ok := n.(*ast.ReturnStmt); ok {
			if v := sf.returnedStep(fd, sig, idx, ret); v.origin != nil {
				origin, typ = v.origin, v.typ
			}
		}
		return true
	})
	return origin, typ
}

// varStep follows every value assigned to a variable. Parameters, captured variables, variables whose
// address is taken and fields are unknown.
func (sf *startFlow) varStep(fd *ast.FuncDecl, obj *types.Var, visiting map[types.Object]bool) stepValue {
	if visiting[obj] {
		return stepValue{}
	}
	visiting[obj] = true
	defer delete(visiting, obj)
	if obj.Pkg() != nil && obj.Parent() == obj.Pkg().Scope() {
		if obj.Pkg() != sf.pass.Pkg {
			return stepValue{cls: stepUnknown}
		}
		init, ok := sf.pkgVarInit[obj]
		if !ok {
			return stepValue{cls: stepUnknown}
		}
		return sf.exprStep(nil, init, visiting)
	}
	if fd == nil || obj.Pos() < fd.Pos() || obj.Pos() >= fd.End() {
		return stepValue{cls: stepUnknown}
	}
	sig := sf.info.Defs[fd.Name].(*types.Func).Type().(*types.Signature)
	for i := 0; i < sig.Params().Len(); i++ {
		if sig.Params().At(i) == obj {
			return stepValue{cls: stepUnknown}
		}
	}
	var v stepValue
	unknown := false
	var assign func(lhs []ast.Expr, rhs []ast.Expr)
	assign = func(lhs []ast.Expr, rhs []ast.Expr) {
		for i, l := range lhs {
			id := identOf(l)
			if id == nil || sf.info.Uses[id] != obj && sf.info.Defs[id] != obj {
				if sf.setsType(l, obj) {
					unknown = true
				}
				continue
			}
			switch {
			case len(rhs) == len(lhs):
				v.add(sf.exprStep(fd, rhs[i], visiting))
			case len(rhs) == 1:
				call, ok := unparen(rhs[0]).(*ast.CallExpr)
				if !ok {
					unknown = true
					continue
				}
				v.add(sf.callStep(fd, call, i))
			default:
				unknown = true
			}
		}
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			ast.Inspect(x.Body, func(n ast.Node) bool {
				if as, ok := n.(*ast.AssignStmt); ok {
					for _, l := range as.Lhs {
						if id := identOf(l); id != nil && sf.info.Uses[id] == obj || sf.setsType(l, obj) {
							unknown = true
						}
					}
				}
				return true
			})
			return false
		case *ast.AssignStmt:
			if x.Tok == token.ASSIGN || x.Tok == token.DEFINE {
				assign(x.Lhs, x.Rhs)
			} else {
				for _, l := range x.Lhs {
					if id := identOf(l); id != nil && sf.info.Uses[id] == obj {
						unknown = true
					}
				}
			}
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(x.Names))
			for i, name := range x.Names {
				lhs[i] = name
			}
			if len(x.Values) > 0 {
				assign(lhs, x.Values)
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				if id := identOf(x.X); id != nil && sf.info.Uses[id] == obj || sf.setsType(x.X, obj) {
					unknown = true
				}
			}
		case *ast.RangeStmt:
			if rootObj(sf.info, x.Key) == obj || x.Value != nil && rootObj(sf.info, x.Value) == obj {
				unknown = true
			}
		}
		return true
	})
	if unknown {
		return stepValue{cls: stepUnknown, producers: v.producers}
	}
	return v
}

// setsType reports whether an assignment to e can change the Type of the step in v: e is v.Type or *v.
// Other fields, like a default value on one of the step's input fields, leave the type alone.
func (sf *startFlow) setsType(e ast.Expr, v types.Object) bool {
	switch x := unparen(e).(type) {
	case *ast.StarExpr:
		id := identOf(x.X)
		return id != nil && sf.info.Uses[id] == v
	case *ast.SelectorExpr:
		id := identOf(x.X)
		return id != nil && sf.info.Uses[id] == v && x.Sel.Name == "Type" && isNamed(sf.info.TypeOf(x.X), pathBridgev2, "LoginStep")
	}
	return false
}

// netCalls returns the calls in a control flow node that reach the network themselves. Goroutines,
// deferred calls and callbacks handed to other functions aren't followed: building a client that's given
// a dial func doesn't make a request.
func (sf *startFlow) netCalls(n ast.Node) []*ast.CallExpr {
	var out []*ast.CallExpr
	calledLits := map[*ast.FuncLit]bool{}
	ast.Inspect(n, func(an ast.Node) bool {
		switch x := an.(type) {
		case *ast.GoStmt, *ast.DeferStmt:
			return false
		case *ast.FuncLit:
			return calledLits[x]
		case *ast.CallExpr:
			if lit := asFuncLit(x.Fun); lit != nil {
				calledLits[lit] = true
			}
			if f, ok := typeutil.Callee(sf.info, x).(*types.Func); ok && sf.net.reachesDirect(f) {
				out = append(out, x)
			}
		}
		return true
	})
	return out
}
