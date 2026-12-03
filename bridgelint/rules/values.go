package rules

import (
	"go/ast"
	"go/token"
	"go/types"
)

// varAssign is one assignment to a local variable.
type varAssign struct {
	pos token.Pos
	// rhs is the right-hand side of the statement, which is empty for a declaration without a value.
	rhs    []ast.Expr
	idx    int
	lhsLen int
	// plain is set for = and :=, and unset for an assignment like +=.
	plain bool
	// inLit is set for an assignment in a function literal, which runs whenever the literal is called.
	inLit bool
}

// value returns what the assignment gives the variable: an expression, or a call and the index of the
// result the variable takes. Both are nil when it's neither, as for the ok of a type assertion.
func (a varAssign) value() (e ast.Expr, call *ast.CallExpr) {
	switch {
	case len(a.rhs) == a.lhsLen:
		return a.rhs[a.idx], nil
	case len(a.rhs) == 1:
		call, _ = unparen(a.rhs[0]).(*ast.CallExpr)
	}
	return nil, call
}

// varUse is what a function does to a local variable: its assignments in source order, and whether it
// can change in a way that isn't one, through its address or as the variable of a range clause.
type varUse struct {
	assigns   []varAssign
	addressed bool
	ranged    bool
}

func scanVar(info *types.Info, body *ast.BlockStmt, v types.Object) varUse {
	var use varUse
	if body == nil {
		return use
	}
	isV := func(e ast.Expr) bool {
		id, ok := unparen(e).(*ast.Ident)
		return ok && (info.Uses[id] == v || info.Defs[id] == v)
	}
	lits := 0
	var stack []ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			if _, ok := stack[len(stack)-1].(*ast.FuncLit); ok {
				lits--
			}
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		assign := func(lhs, rhs []ast.Expr, plain bool) {
			for i, l := range lhs {
				if isV(l) {
					use.assigns = append(use.assigns, varAssign{pos: n.Pos(), rhs: rhs, idx: i, lhsLen: len(lhs), plain: plain, inLit: lits > 0})
				}
			}
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			lits++
		case *ast.AssignStmt:
			assign(x.Lhs, x.Rhs, x.Tok == token.ASSIGN || x.Tok == token.DEFINE)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(x.Names))
			for i, name := range x.Names {
				lhs[i] = name
			}
			assign(lhs, x.Values, true)
		case *ast.RangeStmt:
			if x.Key != nil && isV(x.Key) || x.Value != nil && isV(x.Value) {
				use.ranged = true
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
		change := func(e ast.Expr) {
			if obj := rootObj(info, e); obj != nil && obj.Pkg() == pi.pass.Pkg && obj.Parent() == obj.Pkg().Scope() {
				pv := pi.pkgVars[obj]
				pv.changed = true
				pi.pkgVars[obj] = pv
			}
		}
		for _, f := range pi.pass.Files {
			for _, d := range f.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					continue
				}
				for _, spec := range gd.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, name := range vs.Names {
						if obj := info.Defs[name]; obj != nil && i < len(vs.Values) {
							pi.pkgVars[obj] = pkgVar{init: vs.Values[i]}
						}
					}
				}
			}
		}
		for _, f := range pi.pass.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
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

// deferredAssigns calls fn for each assignment to res, a named result of the function with this body, in
// its deferred closures: the value assigned, which is nil for one of a call's several results, and the
// nodes from the closure's body down to the assignment.
func deferredAssigns(info *types.Info, body *ast.BlockStmt, res *types.Var, fn func(value ast.Expr, path []ast.Node)) {
	inspectFunc(body, func(n ast.Node) bool {
		d, ok := n.(*ast.DeferStmt)
		if !ok {
			return true
		}
		lit, ok := d.Call.Fun.(*ast.FuncLit)
		if !ok {
			return true
		}
		var path []ast.Node
		ast.Inspect(lit.Body, func(n ast.Node) bool {
			if n == nil {
				path = path[:len(path)-1]
				return true
			}
			path = append(path, n)
			if as, ok := n.(*ast.AssignStmt); ok {
				for i, lhs := range as.Lhs {
					if id := identOf(lhs); id == nil || info.Uses[id] != res {
						continue
					}
					var value ast.Expr
					if len(as.Lhs) == len(as.Rhs) {
						value = as.Rhs[i]
					}
					fn(value, path)
				}
			}
			return true
		})
		return true
	})
}

// usesObj reports whether e mentions obj.
func usesObj(info *types.Info, e ast.Node, obj types.Object) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && info.Uses[id] == obj {
			found = true
		}
		return !found
	})
	return found
}
