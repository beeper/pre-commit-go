package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
)

var GRAnalyzer = &analysis.Analyzer{
	Name: "gr",
	Doc:  "general reliability rules (GR001-GR013) found repeatedly in bridge audits",
	Run:  checks(runGR),
}

var (
	cursorFieldRegex = regexp.MustCompile(`(?i:cursor|checkpoint|sync_?token)|(^|_)seq|Seq|^[Pp]ts$|Pts$`)
	stopNameRegex    = regexp.MustCompile(`(?i)disconnect|stop|close|cancel|shutdown`)
)

func runGR(pass *analysis.Pass, pi *pkgInfo, cfg *Config) {
	for _, fd := range pi.declsInOrder() {
		if isTestFile(pass, fd) {
			continue
		}
		checkBodyClose(pass, fd)
		checkRetryBody(pass, fd)
		checkExits(pass, fd)
		if pi.isBridge {
			checkCursorBeforeHandled(pass, fd)
		}
	}
	checkHTTPWithoutCtx(pass)
	if pi.isBridge {
		checkSharedState(pass, pi)
		checkCapabilitiesID(pass, pi)
		// Newer bridgev2 disconnects after LogoutRemote itself.
		if FrameworkLacks(FeatureDisconnectAfterLogout) {
			checkLogoutRemote(pass, pi)
		}
	}
}

func isHTTPResponse(t types.Type) bool {
	return isNamed(t, "net/http", "Response")
}

// checkBodyClose implements GR001.
func checkBodyClose(pass *analysis.Pass, fd *ast.FuncDecl) {
	info := pass.TypesInfo
	type respVar struct {
		obj  types.Object
		node ast.Node
	}
	var vars []respVar
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			return true
		}
		call, ok := unparen(as.Rhs[0]).(*ast.CallExpr)
		if !ok {
			return true
		}
		// Only calls that hand the caller an open body: wrappers may close it before returning.
		f, ok := calleeObj(info, call).(*types.Func)
		if !ok || !isHTTPRoundTrip(f) && !isNetworkPrimitive(f) {
			return true
		}
		for _, lhs := range as.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			if v := info.ObjectOf(id); v != nil && isHTTPResponse(v.Type()) {
				vars = append(vars, respVar{v, as})
			}
		}
		return true
	})
	for _, rv := range vars {
		// The response is passed on when it, or its body, is an argument, a result, a value assigned or part
		// of a literal.
		passed := func(e ast.Expr) bool {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				e = kv.Value
			}
			return refersTo(info, e, rv.obj, "Body")
		}
		handled := anyNode(fd.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				inner, ok := x.X.(*ast.SelectorExpr)
				return ok && x.Sel.Name == "Close" && inner.Sel.Name == "Body" && identOf(inner.X) != nil && info.ObjectOf(identOf(inner.X)) == rv.obj
			case *ast.CallExpr:
				return slices.ContainsFunc(x.Args, passed)
			case *ast.ReturnStmt:
				return slices.ContainsFunc(x.Results, passed)
			case *ast.AssignStmt:
				return x != rv.node && slices.ContainsFunc(x.Rhs, passed)
			case *ast.CompositeLit:
				return slices.ContainsFunc(x.Elts, passed)
			}
			return false
		})
		if !handled {
			report(pass, rv.node, GR001, fmt.Sprintf("%s.Body is never closed; add defer %s.Body.Close() after the error check", rv.obj.Name(), rv.obj.Name()))
		}
	}
}

// checkHTTPWithoutCtx implements GR002.
func checkHTTPWithoutCtx(pass *analysis.Pass) {
	inspectFiles(pass, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch obj := calleeObj(pass.TypesInfo, call); {
		case isPkgFunc(obj, "net/http", httpHelpers...) && recvType(obj) == nil:
			if _, isFunc := obj.(*types.Func); isFunc {
				report(pass, call, GR002, fmt.Sprintf("http.%s uses DefaultClient with no context or timeout; build the request with http.NewRequestWithContext and a client that has a Timeout", obj.Name()))
			}
		case isPkgFunc(obj, "net/http", "NewRequest"):
			report(pass, call, GR002, "http.NewRequest has no context, so the request can't be cancelled; use http.NewRequestWithContext")
		}
		return true
	})
}

// checkRetryBody implements GR003.
func checkRetryBody(pass *analysis.Pass, fd *ast.FuncDecl) {
	info := pass.TypesInfo
	bodyReqs := map[types.Object]ast.Node{}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 1 {
			return true
		}
		call, ok := unparen(as.Rhs[0]).(*ast.CallExpr)
		if !ok {
			return true
		}
		obj := calleeObj(info, call)
		bodyIdx := -1
		if isPkgFunc(obj, "net/http", "NewRequest") {
			bodyIdx = 2
		} else if isPkgFunc(obj, "net/http", "NewRequestWithContext") {
			bodyIdx = 3
		}
		if bodyIdx < 0 || bodyIdx >= len(call.Args) {
			return true
		}
		body := unparen(call.Args[bodyIdx])
		if isNilIdent(info, body) {
			return true
		}
		if sel, ok := body.(*ast.SelectorExpr); ok && sel.Sel.Name == "NoBody" {
			return true
		}
		if id, ok := as.Lhs[0].(*ast.Ident); ok {
			if v := info.ObjectOf(id); v != nil {
				bodyReqs[v] = as
			}
		}
		return true
	})
	if len(bodyReqs) == 0 {
		return
	}
	if setsGetBody(info, fd) {
		return
	}
	// The request is re-sent when a Do can run again without it being built again in between.
	ff := infoFor(pass).flow(fd)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		if obj := calleeObj(info, call); obj == nil || obj.Name() != "Do" {
			return true
		}
		id := identOf(call.Args[0])
		if id == nil || bodyReqs[info.ObjectOf(id)] == nil {
			return true
		}
		at, ok := ff.pointOf(call)
		if !ok {
			return true
		}
		req, send := map[types.Object]bool{info.ObjectOf(id): true}, at.block.Nodes[at.index]
		again := ff.after(at, func(n ast.Node) flowStep {
			switch {
			case ff.assigns(n, req):
				return flowStop
			case n == send:
				return flowFound
			}
			return flowNext
		})
		if again {
			report(pass, call, GR003, fmt.Sprintf("%s is built once with a body and re-sent in a loop; the body is empty on retries. Rebuild the request per attempt or set GetBody", id.Name))
		}
		return true
	})
}

// setsGetBody reports whether fd sets Request.GetBody, which lets the body be replayed on a retry.
func setsGetBody(info *types.Info, fd *ast.FuncDecl) bool {
	return anyNode(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			return isHTTPStruct(fieldRecv(info, x, "GetBody"), "Request")
		case *ast.CompositeLit:
			_, ok := litField(x, "GetBody")
			return ok && isHTTPStruct(info.TypeOf(x), "Request")
		}
		return false
	})
}

// checkExits implements GR004.
func checkExits(pass *analysis.Pass, fd *ast.FuncDecl) {
	if pass.Pkg.Name() == "main" || (fd.Recv == nil && fd.Name.Name == "init") || strings.HasPrefix(fd.Name.Name, "Must") || strings.HasPrefix(fd.Name.Name, "must") {
		return
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch obj := calleeObj(pass.TypesInfo, call); {
		case isPkgFunc(obj, "os", "Exit"):
			report(pass, call, GR004, "os.Exit in connector or library code kills every login on the process; return an error instead")
		// Panic variants aren't reported: they're a logged panic, and plain panics aren't either.
		case isPkgFunc(obj, "log", "Fatal", "Fatalf", "Fatalln"):
			report(pass, call, GR004, fmt.Sprintf("log.%s in connector or library code kills the process; return an error instead", obj.Name()))
		case isPkgFunc(obj, pathZerolog, "Fatal"):
			report(pass, call, GR004, "zerolog Fatal() exits the process; log at Error and return an error instead")
		}
		return true
	})
}

// checkCursorBeforeHandled implements GR008.
func checkCursorBeforeHandled(pass *analysis.Pass, fd *ast.FuncDecl) {
	var loops []ast.Stmt
	inspectFunc(fd.Body, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			queues := anyNode(n, func(m ast.Node) bool {
				call, ok := m.(*ast.CallExpr)
				return ok && isPkgFunc(calleeObj(pass.TypesInfo, call), pathBridgev2, "QueueRemoteEvent")
			})
			if queues {
				loops = append(loops, n.(ast.Stmt))
			}
		}
		return true
	})
	if len(loops) == 0 {
		return
	}
	ff := infoFor(pass).flow(fd)
	// afterLoop reports whether as can run once one of the loops has finished queueing.
	afterLoop := func(as ast.Node) bool {
		return slices.ContainsFunc(loops, func(loop ast.Stmt) bool {
			exit, ok := ff.loopExit(loop)
			return ok && !containsNode(loop, as) && ff.after(exit, func(n ast.Node) flowStep {
				if n == as {
					return flowFound
				}
				return flowNext
			})
		})
	}
	inspectFunc(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || !afterLoop(as) {
			return true
		}
		for _, lhs := range as.Lhs {
			if sel, ok := lhs.(*ast.SelectorExpr); ok && cursorFieldRegex.MatchString(sel.Sel.Name) {
				report(pass, as, GR008, fmt.Sprintf("%s is saved after queueing remote events but before they're handled; a crash loses them. Move the cursor from the event's completion, or disable the portal event buffer", sel.Sel.Name))
				return false
			}
		}
		return true
	})
}

// checkSharedState implements GR009.
func checkSharedState(pass *analysis.Pass, pi *pkgInfo) {
	info := pass.TypesInfo
	reported := map[types.Object]bool{}
	for _, fd := range pi.declsInOrder() {
		if fd.Recv == nil && fd.Name.Name == "init" {
			continue
		}
		if isTestFile(pass, fd) {
			continue
		}
		onceLits := map[*ast.FuncLit]bool{}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			var targets []ast.Expr
			switch x := n.(type) {
			case *ast.FuncLit:
				return !onceLits[x]
			case *ast.AssignStmt:
				if x.Tok == token.DEFINE {
					return true
				}
				targets = x.Lhs
			case *ast.IncDecStmt:
				targets = []ast.Expr{x.X}
			case *ast.CallExpr:
				obj := calleeObj(info, x)
				if (obj == types.Universe.Lookup("delete") || obj == types.Universe.Lookup("clear")) && len(x.Args) > 0 {
					targets = []ast.Expr{x.Args[0]}
				}
				if isOnceCall(obj) {
					for _, arg := range x.Args {
						if lit, ok := unparen(arg).(*ast.FuncLit); ok {
							onceLits[lit] = true
						}
					}
				}
			}
			for _, t := range targets {
				v := pi.ownPkgVar(t)
				if v == nil || reported[v] || !isMutableShared(v.Type()) {
					continue
				}
				reported[v] = true
				report(pass, t, GR009, fmt.Sprintf("package-level %s is written at runtime and shared by every login on the process; move it onto the client or connector", v.Name()))
			}
			return true
		})
	}
}

// isOnceCall matches (*sync.Once).Do, sync.OnceFunc, sync.OnceValue and sync.OnceValues. A write in the
// function they run is a lazy initialisation that happens once, before any reader sees the value.
func isOnceCall(obj types.Object) bool {
	if recv := recvType(obj); recv != nil {
		return obj.Name() == "Do" && isNamed(recv, "sync", "Once")
	}
	return isPkgFunc(obj, "sync", "OnceFunc", "OnceValue", "OnceValues")
}

// isMutableShared reports whether t is a map or slice. sync.Map, atomic.Value and the rest synchronise
// themselves and are structs, so the underlying type is all this has to look at.
func isMutableShared(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Map, *types.Slice:
		return true
	}
	return false
}

// checkCapabilitiesID implements GR011.
func checkCapabilitiesID(pass *analysis.Pass, pi *pkgInfo) {
	info := pass.TypesInfo
	for obj, fd := range pi.decls {
		if obj.Name() != "GetCapabilities" || recvType(obj) == nil {
			continue
		}
		isFeatures := func(e ast.Expr) bool { return isNamed(info.TypeOf(e), pathEvent, "RoomFeatures") }
		idSet := false
		var mutation ast.Node
		var mutatedField string
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, lhs := range as.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || !isFeatures(sel.X) {
					continue
				}
				if sel.Sel.Name == "ID" {
					idSet = true
				} else if mutation == nil && isConditional(pi, fd, as) {
					mutation, mutatedField = as, sel.Sel.Name
				}
			}
			return true
		})
		if mutation != nil && !idSet {
			report(pass, mutation, GR011, fmt.Sprintf("GetCapabilities changes %s but keeps the same RoomFeatures.ID; clients cache features by ID, so give each variant its own ID", mutatedField))
		}
	}
}

// isConditional reports whether n only runs on some calls of fd: it's in a branch or loop, or a function
// literal. A change made on every call gives every result the same features, so one ID still fits.
func isConditional(pi *pkgInfo, fd *ast.FuncDecl, n ast.Node) bool {
	return pi.enclosingFunc(n) != fd || pi.branches(n, func(branch) bool { return true })
}

// checkLogoutRemote implements GR013.
func checkLogoutRemote(pass *analysis.Pass, pi *pkgInfo) {
	for fd, scope := range pi.scopes {
		if scope&ScopeLifecycle == 0 || fd.Name.Name != "LogoutRemote" {
			continue
		}
		stops := func(call *ast.CallExpr) bool {
			switch fun := unparen(call.Fun).(type) {
			case *ast.Ident:
				return stopNameRegex.MatchString(fun.Name)
			case *ast.SelectorExpr:
				return stopNameRegex.MatchString(fun.Sel.Name)
			}
			return false
		}
		if !pi.calls(fd.Body, 1, stops) {
			report(pass, fd.Name, GR013, "LogoutRemote doesn't disconnect the client, so its loops keep running after logout")
		}
	}
}
