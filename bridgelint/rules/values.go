package rules

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
)

// varAssign is one assignment to a local variable.
type varAssign struct {
	// node is the statement that assigns, or the variable itself in a range clause.
	node ast.Node
	// rhs is the right-hand side of the statement, which is empty for a declaration without a value.
	rhs    []ast.Expr
	idx    int
	lhsLen int
	// opaque is set when the value isn't an expression to follow: an assignment like +=, an increment, or
	// a range variable.
	opaque bool
	// inLit is set for an assignment in a function literal, which runs whenever the literal is called, and
	// inDefer when that literal is deferred, so it runs after the function's own code.
	inLit, inDefer bool
}

// value returns what the assignment gives the variable: an expression, or a call and the index of the
// result the variable takes. Both are nil when it's neither, as for the ok of a type assertion.
func (a varAssign) value() (e ast.Expr, call *ast.CallExpr) {
	switch {
	case a.opaque:
	case len(a.rhs) == a.lhsLen:
		return a.rhs[a.idx], nil
	case len(a.rhs) == 1:
		call, _ = unparen(a.rhs[0]).(*ast.CallExpr)
	}
	return nil, call
}

// varUse is what a function does to a local variable: its assignments in source order, and whether its
// address is taken, so it can change without one.
type varUse struct {
	assigns   []varAssign
	addressed bool
}

func scanVar(info *types.Info, body *ast.BlockStmt, v types.Object) varUse {
	var use varUse
	if body == nil {
		return use
	}
	isV := func(e ast.Expr) bool {
		id := identOf(e)
		return id != nil && info.ObjectOf(id) == v
	}
	lits, deferred := 0, 0
	isDeferred := func(stack []ast.Node) bool {
		if len(stack) < 3 {
			return false
		}
		d, ok := stack[len(stack)-3].(*ast.DeferStmt)
		return ok && d.Call == stack[len(stack)-2] && d.Call.Fun == stack[len(stack)-1]
	}
	var stack []ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			if _, ok := stack[len(stack)-1].(*ast.FuncLit); ok {
				lits--
				if isDeferred(stack) {
					deferred--
				}
			}
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		assign := func(node ast.Node, lhs, rhs []ast.Expr, opaque bool) {
			for i, l := range lhs {
				if l != nil && isV(l) {
					use.assigns = append(use.assigns, varAssign{node: node, rhs: rhs, idx: i, lhsLen: len(lhs), opaque: opaque, inLit: lits > 0, inDefer: deferred > 0})
				}
			}
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			lits++
			if isDeferred(stack) {
				deferred++
			}
		case *ast.AssignStmt:
			assign(x, x.Lhs, x.Rhs, x.Tok != token.ASSIGN && x.Tok != token.DEFINE)
		case *ast.IncDecStmt:
			assign(x, []ast.Expr{x.X}, nil, true)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(x.Names))
			for i, name := range x.Names {
				lhs[i] = name
			}
			assign(x, lhs, x.Values, false)
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{x.Key, x.Value} {
				assign(e, []ast.Expr{e}, nil, true)
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND && isV(x.X) {
				use.addressed = true
			}
		}
		return true
	})
	return use
}

// pkgVar is a package-level variable of the package being linted.
type pkgVar struct {
	// init is the expression the variable is declared with, if any.
	init ast.Expr
	// changed is set when something other than the declaration can set the variable: an assignment to it
	// or to part of it, an increment, or taking its address.
	changed bool
}

func (pi *pkgInfo) pkgVar(v types.Object) pkgVar {
	pi.pkgVarsOnce.Do(func() {
		info := pi.pass.TypesInfo
		pi.pkgVars = map[types.Object]pkgVar{}
		update := func(v types.Object, fn func(pv *pkgVar)) {
			pv := pi.pkgVars[v]
			fn(&pv)
			pi.pkgVars[v] = pv
		}
		change := func(e ast.Expr) {
			if v := pi.ownPkgVar(e); v != nil {
				update(v, func(pv *pkgVar) { pv.changed = true })
			}
		}
		for _, f := range pi.pass.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.ValueSpec:
					for i, name := range x.Names {
						if obj := info.Defs[name]; isPkgVar(obj) && i < len(x.Values) {
							update(obj, func(pv *pkgVar) { pv.init = x.Values[i] })
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						change(lhs)
					}
				case *ast.UnaryExpr:
					if x.Op == token.AND {
						change(x.X)
					}
				case *ast.IncDecStmt:
					change(x.X)
				}
				return true
			})
		}
	})
	return pi.pkgVars[v]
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

// follower follows a value back to where it comes from: through the assignments that reach its use,
// package-level variables, the parameters and results of functions of the package, and what deferred
// closures do to a named result. The rules that trace errors, RespErrors and login steps all go through
// it, and add only what a value means to them.
type follower struct {
	pi   *pkgInfo
	info *types.Info
	// args is set to follow a parameter to the argument its function was called with. The error rules
	// leave it unset: a mapper that passes on the errors it doesn't recognise would otherwise be reported
	// at every call, and those are left alone on purpose.
	args bool
	// fns and nodes are the functions and statements being followed, so a cycle ends.
	fns   map[*ast.FuncDecl]bool
	nodes map[ast.Node]bool
}

func newFollower(pi *pkgInfo) *follower {
	return &follower{pi: pi, info: pi.pass.TypesInfo, fns: map[*ast.FuncDecl]bool{}, nodes: map[ast.Node]bool{}}
}

func (fo *follower) withArgs() *follower {
	fo.args = true
	return fo
}

// frame is a function whose values are being followed.
type frame struct {
	// fn is the *ast.FuncDecl or *ast.FuncLit, and nil for the initialiser of a package-level variable.
	fn ast.Node
	// decl is the declared function fn is, or is a literal in.
	decl *ast.FuncDecl
	// args holds what the parameters were called with, in caller.
	args   map[*types.Var]ast.Expr
	caller *frame
	// call is the call in caller that entered fn.
	call *ast.CallExpr
	// depth is how many more calls into functions of the package are followed from here.
	depth int
}

func (pi *pkgInfo) frame(fn ast.Node, depth int) *frame {
	fr := &frame{fn: fn, depth: depth}
	if fn != nil {
		fr.decl, _ = fn.(*ast.FuncDecl)
		if fr.decl == nil {
			fr.decl = enclosing[*ast.FuncDecl](pi, fn)
		}
	}
	return fr
}

// source is one place a value comes from.
type source struct {
	fr *frame
	// node is the statement that produces the value: an assignment or a return.
	node ast.Node
	// expr is the value. When it's one of several results instead, call is the call and idx the result,
	// and when it's the second value of a type assertion or a map or channel read, multi is that.
	expr  ast.Expr
	call  *ast.CallExpr
	multi ast.Expr
	idx   int
	// unknown is set when there's nothing to follow: a parameter of the function the rule started in, a
	// captured variable, a range variable.
	unknown bool
	// zero is set for a variable declared without a value.
	zero bool
	// settled is set when every way from where the value was produced to where it's used establishes
	// what the rule asked about it.
	settled bool
	// wild is set for an assignment in a function literal, which can happen at any time.
	wild bool
}

// follow passes what s holds to expr, or to call when it's one of a call's results, unless there's nothing
// to follow or s is being followed already, and reports whether it did.
func (fo *follower) follow(s source, expr func(fr *frame, e ast.Expr), call func(fr *frame, c *ast.CallExpr, idx int)) bool {
	if s.unknown || s.zero {
		return false
	}
	if s.node != nil {
		if fo.nodes[s.node] {
			return false
		}
		fo.nodes[s.node] = true
		defer delete(fo.nodes, s.node)
	}
	if s.call != nil {
		call(s.fr, s.call, s.idx)
	} else {
		expr(s.fr, s.expr)
	}
	return true
}

// held returns where the value the local variable v has at use comes from, and whether v's address is
// taken, so it can also change in ways that aren't assignments.
func (fo *follower) held(fr *frame, v *types.Var, use ast.Node, settles flowAtom) (srcs []source, addressed bool) {
	ff := fo.pi.flow(fr.fn)
	if ff == nil {
		return []source{{fr: fr, unknown: true}}, false
	}
	at, ok := ff.pointOf(use)
	if !ok {
		return []source{{fr: fr, unknown: true}}, false
	}
	u := ff.use(v)
	defs, entry := ff.reaching(v, at)
	// The latest first: when several are as bad as each other, the one nearest the use is reported.
	slices.SortStableFunc(defs, func(a, b flowDef) int { return cmp.Compare(b.node.Pos(), a.node.Pos()) })
	settled := func(from point) bool {
		return settles != nil && ff.must(from, at, settles, u.cuts, v)
	}
	for _, d := range defs {
		s := source{fr: fr, node: d.node, idx: d.idx, wild: d.wild, settled: !d.wild && settled(d.at)}
		switch value, call := d.value(); {
		case value != nil:
			s.expr = value
		case call != nil:
			s.call = call
		case len(d.rhs) == 1 && !d.opaque:
			s.multi, s.unknown = d.rhs[0], true
		case len(d.rhs) == 0 && !d.opaque:
			s.zero = true
		default:
			s.unknown = true
		}
		srcs = append(srcs, s)
	}
	if entry {
		s := source{fr: fr, unknown: true, settled: settled(ff.entry())}
		if arg, ok := fr.args[v]; ok && fo.args {
			s.fr, s.expr, s.unknown = fr.caller, arg, false
		}
		srcs = append(srcs, s)
	}
	return srcs, u.addressed
}

// enter returns the frame for following call into the function of the package it calls, and a func to
// call when done. The frame is nil when it isn't one, when it's being followed already, and when fr is as
// deep as helpers are followed.
func (fo *follower) enter(fr *frame, call *ast.CallExpr) (*frame, func()) {
	callee := fo.pi.declOf(call)
	if callee == nil || fr.depth <= 0 || fo.fns[callee] {
		return nil, func() {}
	}
	fo.fns[callee] = true
	inner := &frame{fn: callee, decl: callee, caller: fr, call: call, depth: fr.depth - 1, args: map[*types.Var]ast.Expr{}}
	if sig := funcType(fo.info, callee); sig != nil && !sig.Variadic() && sig.Params().Len() == len(call.Args) {
		for i := 0; i < sig.Params().Len(); i++ {
			inner.args[sig.Params().At(i)] = call.Args[i]
		}
	}
	return inner, func() { delete(fo.fns, callee) }
}

// results returns where result idx of the function in fr comes from: its return statements, and what
// its deferred closures assign to a named result. When a deferred closure replaces every value that isn't
// nil, the return statements aren't what the caller gets, so only the closures' assignments count.
// complete is unset when a return statement gives nothing to follow.
func (fo *follower) results(fr *frame, idx int, settles func(v *types.Var) flowAtom) (srcs []source, complete bool) {
	sig, body := funcType(fo.info, fr.fn), funcBody(fr.fn)
	if sig == nil || body == nil || idx >= sig.Results().Len() {
		return nil, false
	}
	named := sig.Results().At(idx)
	if named.Name() == "" || named.Name() == "_" {
		named = nil
	}
	if named != nil {
		replaced := false
		fo.pi.deferred(body, func(lit *ast.FuncLit) {
			inner := &frame{fn: lit, decl: fr.decl, depth: fr.depth}
			for _, a := range scanVar(fo.info, lit.Body, named).assigns {
				s := source{fr: inner, node: a.node, idx: a.idx}
				if s.expr, s.call = a.value(); s.expr == nil && s.call == nil {
					s.unknown = true
				}
				srcs = append(srcs, s)
			}
			replaced = replaced || !fo.pi.keeps(lit, named, nil)
		})
		if replaced {
			return srcs, true
		}
	}
	complete = true
	inspectFunc(body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		switch value, call := returned(ret, sig, idx); {
		case value != nil:
			srcs = append(srcs, source{fr: fr, node: ret, expr: value})
		case call != nil:
			srcs = append(srcs, source{fr: fr, node: ret, call: call, idx: idx})
		case named != nil && len(ret.Results) == 0:
			var atom flowAtom
			if settles != nil {
				atom = settles(named)
			}
			held, _ := fo.held(fr, named, ret, atom)
			for _, s := range held {
				s.node = ret
				srcs = append(srcs, s)
			}
		default:
			complete = false
		}
		return true
	})
	return srcs, complete
}

// deferred calls fn for the function literals the function with this body defers.
func (pi *pkgInfo) deferred(body *ast.BlockStmt, fn func(lit *ast.FuncLit)) {
	inspectFunc(body, func(n ast.Node) bool {
		if d, ok := n.(*ast.DeferStmt); ok {
			if lit, ok := d.Call.Fun.(*ast.FuncLit); ok {
				fn(lit)
			}
		}
		return true
	})
}

// keeps reports whether a deferred literal can leave the named result v as it was: there's a way through
// it that doesn't assign v, other than the ones taken when v is nil or when atom is established.
func (pi *pkgInfo) keeps(lit *ast.FuncLit, v *types.Var, atom flowAtom) bool {
	ff := pi.flow(lit)
	u := ff.use(v)
	spared := func(cond ast.Node, want bool) bool {
		return isNilTest(ff.info, cond, v, want) || atom != nil && atom(cond, want)
	}
	for _, exit := range ff.exits() {
		if _, entry := ff.reaching(v, exit); entry && !ff.must(ff.entry(), exit, spared, u.cuts, v) {
			return true
		}
	}
	return false
}

// isNilTest reports whether cond turning out as want means v is nil: `v == nil` being true, or `v != nil`
// being false.
func isNilTest(info *types.Info, cond ast.Node, v types.Object, want bool) bool {
	be, ok := cond.(*ast.BinaryExpr)
	if !ok || be.Op != token.EQL && be.Op != token.NEQ {
		return false
	}
	isV := func(e ast.Expr) bool { return identOf(e) != nil && info.Uses[identOf(e)] == v }
	return (be.Op == token.EQL) == want && (isV(be.X) && isNilIdent(info, be.Y) || isV(be.Y) && isNilIdent(info, be.X))
}
