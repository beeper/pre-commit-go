package rules

import (
	"fmt"
	"go/ast"
	"go/types"
	"regexp"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/analysis"
)

var MSSAnalyzer = &analysis.Analyzer{
	Name: "mss",
	Doc:  "message status rules (MSS001-MSS005): Matrix handlers must return truthful, human message statuses",
	Run:  checks(runMSS),

	Requires: []*analysis.Analyzer{NetAnalyzer, ErrAnalyzer},
}

// classifierNameRegex matches names with Code, Kind, Class, Reason or Status as a camelCase word, so
// codeOf and slackErrorCode match but decodeError doesn't.
var classifierNameRegex = regexp.MustCompile(`^(code|kind|class|reason|status)|Code|Kind|Class|Reason|Status`)

var permanentReasons = map[string]bool{
	"MessageStatusUnsupported":  true,
	"MessageStatusNoPermission": true,
}

// errorOnlyLogged are handlers whose errors bridgev2 only logs (or never calls), so no message status
// is sent for them.
var errorOnlyLogged = map[string]bool{
	"HandleMatrixReadReceipt": true,
	"HandleMatrixTyping":      true,
	"HandleMatrixViewingChat": true,
}

func runMSS(pass *analysis.Pass, pi *pkgInfo, cfg *Config) {
	ef := errFlowFor(pass, readStatus)
	if !pi.isBridge {
		return
	}
	classifiers := findClassifiers(pi, cfg)

	for _, fd := range pi.funcsWithScope(ScopeMatrixHandler) {
		idx := errorResultIndex(funcType(pass.TypesInfo, fd))
		if idx < 0 {
			continue
		}
		if errorOnlyLogged[fd.Name.Name] {
			checkBlockingSends(pass, fd)
			continue
		}
		hint := ""
		usesClassifier := func(call *ast.CallExpr) bool {
			f, ok := calleeObj(pass.TypesInfo, call).(*types.Func)
			return ok && classifiers[f.Origin()]
		}
		if len(classifiers) > 0 && !pi.calls(fd.Body, 2, usesClassifier) {
			hint = fmt.Sprintf(" (this package has %s to tell its errors apart)", strings.Join(classifierNames(classifiers), ", "))
		}
		ef.returnedErrors(fd, idx, func(ret *ast.ReturnStmt, o errOrigin) {
			switch o.kind {
			case errConstructed:
				if !o.hasCallee() {
					// A plain error that wraps nothing from the network is usually an internal
					// invariant; a generic failure status is fine for those.
					return
				}
				report(pass, ret, MSS001, fmt.Sprintf("%s returns %s; map the network error to a bridgev2.MessageStatus%s", fd.Name.Name, describeOrigin(pass.Fset, o), hint))
			case errRaw:
				report(pass, ret, MSS001, fmt.Sprintf("%s returns %s; map it to a bridgev2.MessageStatus%s", fd.Name.Name, describeOrigin(pass.Fset, o), hint))
			}
		})
		checkBlockingSends(pass, fd)
	}

	eachStatusChain(pi, func(c *statusChain) {
		checkStatusChain(pass, ef, c)
	})
}

func checkStatusChain(pass *analysis.Pass, ef *errFlow, c *statusChain) {
	info := pass.TypesInfo
	var innerOrigin errOrigin
	if c.inner != nil {
		innerOrigin = ef.classify(infoFor(pass).enclosingFunc(c.root), c.inner, c.root.Pos(), 1)
	}

	// MSS002
	if c.known && !c.hasStatus() {
		if reason, ok := c.reason(info); ok && permanentReasons[reason] {
			report(pass, c.node(), MSS002, fmt.Sprintf("status has ErrorReason %s but no WithStatus(event.MessageStatusFail), so clients offer a retry that can't work", reason))
		}
	}

	// MSS003
	if c.has("WithErrorAsMessage") {
		switch {
		case innerOrigin.kind == errRaw:
			report(pass, c.node(), MSS003, fmt.Sprintf("WithErrorAsMessage shows the %s to users; write a fixed human message with WithMessage", describeOrigin(pass.Fset, innerOrigin)))
		case innerOrigin.formatsErr:
			report(pass, c.node(), MSS003, "WithErrorAsMessage shows an error that formats another error or a status code; write a fixed human message with WithMessage")
		case innerOrigin.kind == errJoin:
			report(pass, c.node(), MSS003, "WithErrorAsMessage shows an errors.Join result to users")
		}
	}
	if m, ok := c.message(); ok && exprShowsError(pass, m) {
		report(pass, m, MSS003, "status message is built from raw error text; use a fixed human string and keep the error as InternalError")
	}

	// MSS004 (partial): certain=true on a timeout
	if certain, ok := c.certain(info); ok && certain && c.inner != nil && mentionsTimeout(info, c.inner) {
		report(pass, c.node(), MSS004, "WithIsCertain(true) on a timeout; the message may have been sent, so certainty should be false")
	}

	// MSS005: WrapErrorInStatus defaults ErrorReason to GenericError, so only literals can leave it empty.
	if _, isLit := c.root.(*ast.CompositeLit); isLit {
		checkMissingReason(pass, c)
	}
}

func checkMissingReason(pass *analysis.Pass, c *statusChain) {
	info := pass.TypesInfo
	if _, hasMsg := c.message(); hasMsg {
		if _, hasCertain := c.certain(info); hasCertain || c.has("WithIsCertain") {
			if _, hasReason := c.reason(info); !hasReason {
				report(pass, c.node(), MSS005, "status sets a message and certainty but no ErrorReason; reasons drive checkpoints and analytics")
			}
		}
	}
}

// exprShowsError reports whether e turns an error into text: err.Error(), fmt.Sprint*(..., err).
func exprShowsError(pass *analysis.Pass, e ast.Expr) bool {
	info := pass.TypesInfo
	return anyNode(e, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return false
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(call.Args) == 0 && isErrorType(info.TypeOf(sel.X)) && !isLocalErrorType(pass, info.TypeOf(sel.X)) {
			return true
		}
		return isPkgFunc(calleeObj(info, call), "fmt", "Sprintf", "Sprint", "Sprintln") &&
			slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return isErrorType(info.TypeOf(arg)) })
	})
}

// mentionsTimeout reports whether e is a timeout: one of the standard deadline sentinels, or a call to
// net.Error's Timeout method. A library's own timeout error isn't recognisable without being told, and
// guessing from the name of the variable holding it flagged unrelated code.
func mentionsTimeout(info *types.Info, e ast.Expr) bool {
	return anyNode(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			return isPkgFunc(info.Uses[x.Sel], "context", "DeadlineExceeded") || isPkgFunc(info.Uses[x.Sel], "os", "ErrDeadlineExceeded")
		case *ast.CallExpr:
			obj, ok := calleeObj(info, x).(*types.Func)
			return ok && obj.Name() == "Timeout" && isNamed(recvType(obj), "net", "Error")
		}
		return false
	})
}

// findClassifiers returns package functions shaped func(error) string|int that call errors.As, plus configured ones.
func findClassifiers(pi *pkgInfo, cfg *Config) map[*types.Func]bool {
	out := map[*types.Func]bool{}
	configured := map[string]bool{}
	for _, name := range cfg.Classifiers {
		configured[name] = true
	}
	for obj, fd := range pi.decls {
		if configured[obj.Name()] {
			out[obj] = true
			continue
		}
		sig := obj.Type().(*types.Signature)
		if sig.Params().Len() != 1 || sig.Results().Len() < 1 || !isErrorInterface(sig.Params().At(0).Type()) {
			continue
		}
		basic, ok := sig.Results().At(0).Type().Underlying().(*types.Basic)
		if !ok || basic.Info()&(types.IsString|types.IsInteger) == 0 || !classifierNameRegex.MatchString(obj.Name()) {
			continue
		}
		callsAs := anyNode(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			return ok && isPkgFunc(calleeObj(pi.pass.TypesInfo, call), "errors", "As", "AsType")
		})
		if callsAs {
			out[obj] = true
		}
	}
	return out
}

func classifierNames(m map[*types.Func]bool) []string {
	var names []string
	for f := range m {
		names = append(names, f.Name())
	}
	sort.Strings(names)
	return names
}

// checkBlockingSends implements GR007 for a Matrix handler.
func checkBlockingSends(pass *analysis.Pass, fd *ast.FuncDecl) {
	pi := infoFor(pass)
	inspectFunc(fd.Body, func(n ast.Node) bool {
		send, ok := n.(*ast.SendStmt)
		if !ok {
			return true
		}
		if parent, ok := pi.parents[send].(*ast.CommClause); ok && parent.Comm == send {
			if sel, ok := pi.parents[parent].(*ast.BlockStmt); ok {
				if ss, ok := pi.parents[sel].(*ast.SelectStmt); ok && selectHasDefault(ss) {
					return true
				}
			}
			if hasReceiveCase(pi, parent) {
				return true
			}
		}
		if ch, ok := pass.TypesInfo.TypeOf(send.Chan).Underlying().(*types.Chan); ok && ch != nil {
			report(pass, send, GR007, fmt.Sprintf("%s does a channel send that can block the portal event loop; use select with a default or ctx.Done() case", fd.Name.Name))
		}
		return true
	})
}

func selectHasDefault(ss *ast.SelectStmt) bool {
	for _, s := range ss.Body.List {
		if cc, ok := s.(*ast.CommClause); ok && cc.Comm == nil {
			return true
		}
	}
	return false
}

// hasReceiveCase reports whether the select around cc also waits on a receive, like ctx.Done(), a timer
// or a stop channel, so the send gives up instead of blocking forever.
func hasReceiveCase(pi *pkgInfo, cc *ast.CommClause) bool {
	block, ok := pi.parents[cc].(*ast.BlockStmt)
	if !ok {
		return false
	}
	for _, s := range block.List {
		other, ok := s.(*ast.CommClause)
		if !ok || other == cc || other.Comm == nil {
			continue
		}
		if _, isSend := other.Comm.(*ast.SendStmt); !isSend {
			return true
		}
	}
	return false
}

// isLocalErrorType reports whether t is a concrete error type declared in the package being linted, or in
// another package of its module that isn't a network library. Its Error method is the bridge's own text
// (often a fixed user-facing notice), not a raw error from a library.
func isLocalErrorType(pass *analysis.Pass, t types.Type) bool {
	named := namedType(t)
	if named == nil || types.IsInterface(named) || named.Obj().Pkg() == nil {
		return false
	}
	pkg := named.Obj().Pkg()
	if pkg == pass.Pkg {
		return true
	}
	return pass.Module != nil && pass.Module.Path != "" && pathWithin(pkg.Path(), pass.Module.Path) && !netOf(pass).pkgReaches(pkg)
}
