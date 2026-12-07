package rules

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

// chain is a value built from a root, like a literal or a constructor call, and the With...() methods
// called on it. MessageStatuses and RespErrors are both built this way.
type chain struct {
	node ast.Expr
	// root is what the methods are called on, and inner is root with the method calls made directly on it,
	// where another one can be appended.
	root, inner ast.Expr
	lit         *ast.CompositeLit
	fields      map[string]ast.Expr
	// methods holds the arguments of the outermost call of each method.
	methods map[string][]ast.Expr
}

// parseChain reads e down through the methods called on values isType accepts, and through what step
// returns for any other expression, to the root the value is built from. The nodes it's made of are
// recorded in seen, when given.
func parseChain(info *types.Info, e ast.Expr, isType func(types.Type) bool, seen map[ast.Node]bool, step func(c *chain, x ast.Expr) ast.Expr) chain {
	c := chain{node: e, methods: map[string][]ast.Expr{}}
	cur := unparen(e)
	for {
		if seen != nil {
			seen[cur] = true
		}
		var next ast.Expr
		if call, ok := cur.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isType(info.TypeOf(sel.X)) && isType(info.TypeOf(call)) {
				if _, ok := c.methods[sel.Sel.Name]; !ok {
					c.methods[sel.Sel.Name] = call.Args
				}
				if c.inner == nil {
					c.inner = call
				}
				next = sel.X
			}
		}
		if next == nil {
			next = step(&c, cur)
		}
		if next == nil {
			break
		}
		cur = unparen(next)
	}
	c.root = cur
	if c.inner == nil {
		c.inner = cur
	}
	if lit, ok := cur.(*ast.CompositeLit); ok && isType(info.TypeOf(lit)) {
		c.lit, c.fields = lit, litFields(lit)
	}
	return c
}

func (c *chain) has(method string) bool {
	_, ok := c.methods[method]
	return ok
}

// arg returns the expression a property is set to: the argument of method, or else the literal's field.
func (c *chain) arg(method, field string) (ast.Expr, bool) {
	if args := c.methods[method]; len(args) == 1 {
		return args[0], true
	}
	e, ok := c.fields[field]
	return e, ok
}

// eachExpr calls fn for the expressions of the package's files, other than the ones that are part of a value
// fn has already read: fn records the nodes it reads in seen.
func eachExpr(pass *analysis.Pass, fn func(e ast.Expr, seen map[ast.Node]bool)) {
	seen := map[ast.Node]bool{}
	inspectFiles(pass, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && !seen[n] {
			fn(e, seen)
		}
		return true
	})
}

// statusChain is a bridgev2.MessageStatus built by WrapErrorInStatus(...).With...() calls or a literal.
type statusChain struct {
	chain
	// known is set when the root is WrapErrorInStatus or a literal, so fields not set in the chain are defaults.
	known bool
	// err is the error passed to WrapErrorInStatus, or the literal's InternalError.
	err ast.Expr
}

func isMessageStatus(t types.Type) bool {
	return isNamed(t, pathBridgev2, "MessageStatus")
}

// eachStatusChain calls fn for every outermost MessageStatus chain in the package.
func eachStatusChain(pi *pkgInfo, fn func(c *statusChain)) {
	info := pi.pass.TypesInfo
	eachExpr(pi.pass, func(e ast.Expr, seen map[ast.Node]bool) {
		switch e.(type) {
		case *ast.CallExpr, *ast.CompositeLit:
		default:
			return
		}
		if !isMessageStatus(info.TypeOf(e)) {
			return
		}
		c := &statusChain{}
		c.chain = parseChain(info, e, isMessageStatus, seen, func(_ *chain, x ast.Expr) ast.Expr {
			if call, ok := x.(*ast.CallExpr); ok && len(call.Args) == 1 && isPkgFunc(calleeObj(info, call), pathBridgev2, "WrapErrorInStatus") {
				c.known, c.err = true, call.Args[0]
			}
			return nil
		})
		if c.lit != nil {
			c.known, c.err = true, c.fields["InternalError"]
		}
		if c.known || len(c.methods) > 0 {
			fn(c)
		}
	})
}

// reason returns the name of the event.MessageStatusReason constant the chain sets, if any.
func (c *statusChain) reason() (string, bool) {
	e, ok := c.arg("WithErrorReason", "ErrorReason")
	if !ok {
		return "", false
	}
	switch x := unparen(e).(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name, true
	case *ast.Ident:
		return x.Name, true
	}
	return "?", true
}

func (c *statusChain) certain(info *types.Info) (bool, bool) {
	if e, ok := c.arg("WithIsCertain", "IsCertain"); ok {
		return constBool(info, e)
	}
	return false, false
}
