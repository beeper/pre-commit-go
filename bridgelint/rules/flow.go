package rules

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"sort"
	"sync"

	"golang.org/x/tools/go/cfg"
)

// funcFlow is the control flow graph of one function. Every rule that depends on the order things happen
// in asks it: which assignments to a variable can reach a point, which branches were taken on the way
// there, and what can run afterwards. Function literals are separate functions with their own graph.
type funcFlow struct {
	pi   *pkgInfo
	info *types.Info
	body *ast.BlockStmt
	g    *cfg.CFG
	// preds holds the live predecessors of each block.
	preds map[*cfg.Block][]*cfg.Block
	spans []flowSpan
	// rangeVars holds the key and value expressions of range statements, which the graph has as plain nodes.
	rangeVars map[ast.Node]bool

	mu   sync.Mutex
	uses map[types.Object]*flowUse
}

// point is a node of the graph: the index of a node in a block. Index -1 is before the block's first node.
type point struct {
	block *cfg.Block
	index int
}

type flowSpan struct {
	pos, end token.Pos
	at       point
}

// flowDef is an assignment to a variable, with where it happens.
type flowDef struct {
	varAssign
	at point
	// wild is set for an assignment in a function literal, which can happen whenever the literal runs.
	wild bool
}

type flowUse struct {
	varUse
	defs []flowDef
	// cuts are the points where the variable gets a new value, so what was known about the old one ends.
	cuts map[point]bool
}

func (pi *pkgInfo) flow(fn ast.Node) *funcFlow {
	body := funcBody(fn)
	if body == nil {
		return nil
	}
	return loadOrBuild(&pi.flows, body, func() *funcFlow { return pi.buildFlow(body) })
}

func (pi *pkgInfo) buildFlow(body *ast.BlockStmt) *funcFlow {
	ff := &funcFlow{pi: pi, info: pi.pass.TypesInfo, body: body, preds: map[*cfg.Block][]*cfg.Block{}, rangeVars: map[ast.Node]bool{}, uses: map[types.Object]*flowUse{}}
	ff.g = cfg.New(body, func(call *ast.CallExpr) bool {
		id := identOf(call.Fun)
		return id == nil || ff.info.Uses[id] != types.Universe.Lookup("panic")
	})
	for _, b := range ff.g.Blocks {
		if rs, ok := b.Stmt.(*ast.RangeStmt); ok && b.Kind == cfg.KindRangeLoop {
			for _, e := range []ast.Expr{rs.Key, rs.Value} {
				if e != nil {
					ff.rangeVars[e] = true
				}
			}
		}
		for i, n := range b.Nodes {
			ff.spans = append(ff.spans, flowSpan{n.Pos(), n.End(), point{b, i}})
		}
		if !b.Live {
			continue
		}
		for _, s := range b.Succs {
			if !slices.Contains(ff.preds[s], b) {
				ff.preds[s] = append(ff.preds[s], b)
			}
		}
	}
	sort.SliceStable(ff.spans, func(i, j int) bool {
		a, b := ff.spans[i], ff.spans[j]
		return a.pos < b.pos || a.pos == b.pos && a.end > b.end
	})
	return ff
}

func (ff *funcFlow) entry() point {
	return point{ff.g.Blocks[0], -1}
}

// exits returns the points where the function returns.
func (ff *funcFlow) exits() []point {
	var out []point
	for _, b := range ff.g.Blocks {
		for i, n := range b.Nodes {
			if _, ok := n.(*ast.ReturnStmt); ok && b.Live {
				out = append(out, point{b, i})
			}
		}
	}
	return out
}

// pointOf returns the node of the graph that n is, or is part of.
func (ff *funcFlow) pointOf(n ast.Node) (point, bool) {
	i := sort.Search(len(ff.spans), func(i int) bool { return ff.spans[i].pos > n.Pos() })
	// The nodes of a select's cases overlap, so the closest one before n isn't always the one around it.
	for j := i - 1; j >= 0 && j >= i-4; j-- {
		if s := ff.spans[j]; s.pos <= n.Pos() && n.End() <= s.end {
			return s.at, true
		}
	}
	return point{}, false
}

// loopExit returns the point control is at when the loop statement ends.
func (ff *funcFlow) loopExit(loop ast.Stmt) (point, bool) {
	for _, b := range ff.g.Blocks {
		if b.Stmt == loop && (b.Kind == cfg.KindForDone || b.Kind == cfg.KindRangeDone) {
			return point{b, -1}, true
		}
	}
	return point{}, false
}

func (ff *funcFlow) use(v types.Object) *flowUse {
	ff.mu.Lock()
	defer ff.mu.Unlock()
	if u, ok := ff.uses[v]; ok {
		return u
	}
	u := &flowUse{varUse: scanVar(ff.info, ff.body, v), cuts: map[point]bool{}}
	for _, a := range u.assigns {
		d := flowDef{varAssign: a, wild: a.inLit}
		if at, ok := ff.pointOf(a.node); ok && !a.inLit {
			d.at = at
			u.cuts[at] = true
		} else {
			d.wild = true
		}
		u.defs = append(u.defs, d)
	}
	ff.uses[v] = u
	return u
}

// reaching returns the assignments to v whose value it can still hold at at, and whether the value it had
// when the function started can be one of them: a parameter's argument, or a captured variable's value.
// Assignments in function literals can happen at any time, so they always count, other than the ones in
// deferred literals, which run after the function's own code.
func (ff *funcFlow) reaching(v types.Object, at point) (defs []flowDef, entry bool) {
	u := ff.use(v)
	byBlock := map[*cfg.Block][]flowDef{}
	for _, d := range u.defs {
		switch {
		case !d.wild:
			byBlock[d.at.block] = append(byBlock[d.at.block], d)
		case !d.inDefer:
			defs = append(defs, d)
		}
	}
	seen := map[*cfg.Block]bool{}
	var walk func(b *cfg.Block, before int)
	walk = func(b *cfg.Block, before int) {
		var last *flowDef
		for i, d := range byBlock[b] {
			if d.at.index < before && (last == nil || d.at.index >= last.at.index) {
				last = &byBlock[b][i]
			}
		}
		if last != nil {
			defs = append(defs, *last)
			return
		}
		if b == ff.g.Blocks[0] {
			entry = true
		}
		for _, p := range ff.preds[b] {
			if !seen[p] {
				seen[p] = true
				walk(p, len(p.Nodes))
			}
		}
	}
	walk(at.block, at.index)
	return defs, entry
}

// reachingAt is reaching for the node of the graph that n is part of, and ok is unset when there's none.
func (ff *funcFlow) reachingAt(v types.Object, n ast.Node) (defs []flowDef, entry, ok bool) {
	at, ok := ff.pointOf(n)
	if !ok {
		return nil, false, false
	}
	defs, entry = ff.reaching(v, at)
	return defs, entry, true
}

// sameValue reports whether v holds the same value at a and b: the same assignments reach both.
func (ff *funcFlow) sameValue(v types.Object, a, b ast.Node) bool {
	da, ea, oka := ff.reachingAt(v, a)
	db, eb, okb := ff.reachingAt(v, b)
	sameNode := func(d flowDef) func(flowDef) bool { return func(o flowDef) bool { return o.node == d.node } }
	return oka && okb && ea == eb && len(da) == len(db) && !slices.ContainsFunc(da, func(d flowDef) bool { return !slices.ContainsFunc(db, sameNode(d)) })
}

// assigns reports whether the node n of the graph gives one of vars a new value.
func (ff *funcFlow) assigns(n ast.Node, vars map[types.Object]bool) bool {
	if len(vars) == 0 {
		return false
	}
	if ff.rangeVars[n] {
		return vars[ff.info.ObjectOf(identOf(n.(ast.Expr)))]
	}
	isVar := func(e ast.Expr) bool {
		id := identOf(e)
		return id != nil && vars[ff.info.ObjectOf(id)]
	}
	return anyNode(n, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			return slices.ContainsFunc(x.Lhs, isVar)
		case *ast.IncDecStmt:
			return isVar(x.X)
		}
		return false
	})
}

// flowAtom says whether a branch establishes what a rule is looking for: cond is the condition of an if,
// a loop or a tagless switch case, split at &&, || and !, or the *ast.CaseClause of a switch with a tag
// or a type switch, and want is how it turned out: the condition's value, or whether the clause matched.
type flowAtom func(cond ast.Node, want bool) bool

// when reports whether cond turning out as want establishes atom.
func when(cond ast.Node, want bool, atom flowAtom) bool {
	e, ok := cond.(ast.Expr)
	if !ok {
		return atom(cond, want)
	}
	switch x := unparen(e).(type) {
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			return when(x.X, !want, atom)
		}
	case *ast.BinaryExpr:
		switch {
		case x.Op != token.LAND && x.Op != token.LOR:
		case (x.Op == token.LAND) == want:
			// Both sides are known, so either can establish it.
			return when(x.X, want, atom) || when(x.Y, want, atom)
		default:
			return when(x.X, want, atom) && when(x.Y, want, atom)
		}
	}
	return atom(unparen(e), want)
}

// test returns what the two-way branch at the end of b decides, for the block's first successor: a
// condition, or the clause a switch is trying. The second successor is the other outcome when decides is
// set; a clause with several values isn't ruled out until the last of them is.
func (ff *funcFlow) test(b *cfg.Block) (cond ast.Node, decides bool) {
	if len(b.Succs) != 2 {
		return nil, false
	}
	then := b.Succs[0]
	switch then.Kind {
	case cfg.KindIfThen:
		return then.Stmt.(*ast.IfStmt).Cond, true
	case cfg.KindForBody:
		if loop := then.Stmt.(*ast.ForStmt); loop.Cond != nil {
			return loop.Cond, true
		}
	case cfg.KindSwitchCaseBody:
		cc, ok := then.Stmt.(*ast.CaseClause)
		if !ok {
			return nil, false
		}
		if ff.pi.taglessSwitch(cc) != nil {
			if len(b.Nodes) == 0 {
				return nil, false
			}
			if e, ok := b.Nodes[len(b.Nodes)-1].(ast.Expr); ok && slices.Contains(cc.List, e) {
				return e, true
			}
			return nil, false
		}
		next := b.Succs[1]
		return cc, len(next.Succs) != 2 || next.Succs[0] != then
	}
	return nil, false
}

// must reports whether every way of getting from from to at takes a branch that establishes atom, with
// nothing after it assigning a variable the branch's condition reads, or one of kill. Paths through cuts
// don't count: those are where the value in question is replaced, so they aren't ways of getting it there.
func (ff *funcFlow) must(from, at point, atom flowAtom, cuts map[point]bool, kill ...types.Object) bool {
	type outcome [2]bool
	gen := map[*cfg.Block]outcome{}
	vars := map[types.Object]bool{}
	for _, v := range kill {
		vars[v] = true
	}
	for _, b := range ff.g.Blocks {
		cond, decides := ff.test(b)
		if cond == nil || !b.Live {
			continue
		}
		o := outcome{when(cond, true, atom), decides && when(cond, false, atom)}
		if !o[0] && !o[1] {
			continue
		}
		gen[b] = o
		if _, isExpr := cond.(ast.Expr); isExpr {
			ast.Inspect(cond, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && !isPkgVar(ff.info.Uses[id]) {
					if v, ok := ff.info.Uses[id].(*types.Var); ok {
						vars[v] = true
					}
				}
				return true
			})
		}
	}
	if len(gen) == 0 {
		return false
	}
	const (
		unreached = iota
		established
		open
	)
	in := map[*cfg.Block]int{}
	// out is the state a block passes on to its successor i.
	out := func(b *cfg.Block, i int) int {
		state, first := in[b], 0
		if b == from.block {
			state, first = open, from.index+1
		}
		if state == unreached {
			return unreached
		}
		for j := first; j < len(b.Nodes); j++ {
			if cuts[point{b, j}] {
				return unreached
			}
			if state == established && ff.assigns(b.Nodes[j], vars) {
				state = open
			}
		}
		if gen[b][i] && len(b.Succs) == 2 {
			return established
		}
		return state
	}
	for changed := true; changed; {
		changed = false
		for _, b := range ff.g.Blocks {
			state := unreached
			for _, p := range ff.preds[b] {
				for i, s := range p.Succs {
					if s == b {
						state = max(state, out(p, i))
					}
				}
			}
			if state != in[b] {
				in[b], changed = state, true
			}
		}
	}
	first := 0
	state := in[at.block]
	if at.block == from.block && at.index > from.index {
		// Straight on from where it started, unless something in between replaces the value.
		state, first = open, from.index+1
		for j := first; j < at.index; j++ {
			if cuts[point{at.block, j}] {
				state, first = in[at.block], 0
				break
			}
		}
	}
	if state != established {
		return false
	}
	for j := first; j < at.index; j++ {
		if ff.assigns(at.block.Nodes[j], vars) {
			return false
		}
	}
	return true
}

// holds reports whether atom is established wherever at is reached from the start of the function.
func (ff *funcFlow) holds(at ast.Node, atom flowAtom, kill ...types.Object) bool {
	p, ok := ff.pointOf(at)
	return ok && ff.must(ff.entry(), p, atom, nil, kill...)
}

// precedes reports whether a can have run by the time b does: they're in the same node of the graph, or
// b can run after a.
func (ff *funcFlow) precedes(a, b ast.Node) bool {
	pa, oka := ff.pointOf(a)
	pb, okb := ff.pointOf(b)
	if !oka || !okb {
		return false
	}
	target := pb.block.Nodes[pb.index]
	return pa == pb || ff.after(pa, func(n ast.Node) flowStep {
		if n == target {
			return flowFound
		}
		return flowNext
	})
}

type flowStep int

const (
	flowNext  flowStep = iota
	flowStop           // nothing past this node on this path matters
	flowFound          // this is what the walk was looking for
)

// after calls visit for the nodes that can run after from, and reports whether it found what it was
// looking for. A node in a loop comes after itself.
func (ff *funcFlow) after(from point, visit func(n ast.Node) flowStep) bool {
	seen := map[*cfg.Block]bool{}
	var walk func(b *cfg.Block, first int) bool
	walk = func(b *cfg.Block, first int) bool {
		for _, n := range b.Nodes[first:] {
			switch visit(n) {
			case flowFound:
				return true
			case flowStop:
				return false
			}
		}
		for _, s := range b.Succs {
			if !seen[s] {
				seen[s] = true
				if walk(s, 0) {
					return true
				}
			}
		}
		return false
	}
	return walk(from.block, from.index+1)
}

// branch is a conditional or loop that a node is inside.
type branch struct {
	stmt ast.Stmt
	// clause is the case the node is in, for a switch or type switch.
	clause *ast.CaseClause
	// inElse is set when the node is in the else of an if.
	inElse bool
	// direct is set when the node is a statement of the branch's own block, not nested further.
	direct bool
}

// branches calls fn for the conditionals and loops n is inside in its function, innermost first, until
// fn returns true, and reports whether it did. Which branch a statement is written in is a question
// about the source; what's known when it runs is one for funcFlow.
func (pi *pkgInfo) branches(n ast.Node, fn func(br branch) bool) bool {
	prev := n
	for p := pi.parents[n]; p != nil; prev, p = p, pi.parents[p] {
		var br branch
		switch x := p.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			return false
		case *ast.IfStmt:
			if prev != x.Body && prev != x.Else {
				continue
			}
			br = branch{stmt: x, inElse: prev == x.Else, direct: pi.parents[n] == prev}
		case *ast.CaseClause:
			if st, ok := prev.(ast.Stmt); !ok || !slices.Contains(x.Body, st) {
				continue
			}
			br = branch{stmt: pi.parents[pi.parents[x]].(ast.Stmt), clause: x, direct: pi.parents[n] == x}
		case *ast.ForStmt:
			br = branch{stmt: x, direct: pi.parents[n] == x.Body}
		case *ast.RangeStmt:
			br = branch{stmt: x, direct: pi.parents[n] == x.Body}
		case *ast.SelectStmt:
			br = branch{stmt: x}
		default:
			continue
		}
		if fn(br) {
			return true
		}
	}
	return false
}
