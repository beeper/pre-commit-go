package rules

import (
	"go/ast"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
)

var MCAnalyzer = &analysis.Analyzer{
	Name: "mc",
	Doc:  "Matrix content rules (MC001-MC003): avatar hashes, media info and capabilities that clients depend on",
	Run:  checks(runMC),
}

func runMC(pass *analysis.Pass, pi *pkgInfo, cfg *Config) {
	inspectFiles(pass, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			if body := funcBody(n); body != nil {
				checkAvatarHash(pass, body)
				checkMediaInfo(pass, body)
			}
		}
		return true
	})
	checkGIFCapability(pass)
}

// literalTargets maps each composite literal assigned or declared in body to the expression it's stored in.
func literalTargets(pi *pkgInfo, body ast.Node) map[*ast.CompositeLit]ast.Expr {
	targets := map[*ast.CompositeLit]ast.Expr{}
	ast.Inspect(body, func(n ast.Node) bool {
		if lit, ok := n.(*ast.CompositeLit); ok {
			if target := pi.storedIn(lit); target != nil {
				targets[lit] = target
			}
		}
		return true
	})
	return targets
}

// checkAvatarHash implements MC001: bridgev2 compares the hash of a pre-uploaded avatar with the stored one
// and skips the update when they match and an MXC is already set, so an MXC without a hash makes every
// avatar change after the first a no-op.
func checkAvatarHash(pass *analysis.Pass, body *ast.BlockStmt) {
	info := pass.TypesInfo
	isAvatar := func(e ast.Expr) bool { return isNamed(info.TypeOf(e), pathBridgev2, "Avatar") }
	isStringConst := func(e ast.Expr) bool {
		_, ok := constString(info, e)
		return ok
	}
	targets := literalTargets(infoFor(pass), body)
	var hashAssigns []*ast.SelectorExpr
	// hashSet reports whether a Hash is assigned to the avatar in target after it's built.
	hashSet := func(lit *ast.CompositeLit, target string) bool {
		ff := infoFor(pass).flow(body)
		at, ok := ff.pointOf(lit)
		return ok && ff.after(at, func(n ast.Node) flowStep {
			if slices.ContainsFunc(hashAssigns, func(sel *ast.SelectorExpr) bool { return containsNode(n, sel) && types.ExprString(sel.X) == target }) {
				return flowFound
			}
			return flowNext
		})
	}
	type built struct {
		lit     *ast.CompositeLit
		hasHash bool
	}
	litFor := map[string]built{}
	var mxcAssigns []*ast.SelectorExpr
	var noHash []*ast.KeyValueExpr
	inspectFunc(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				sel, ok := unparen(lhs).(*ast.SelectorExpr)
				if !ok || !isAvatar(sel.X) {
					continue
				}
				switch sel.Sel.Name {
				case "Hash":
					hashAssigns = append(hashAssigns, sel)
				case "MXC":
					if len(x.Lhs) == len(x.Rhs) && isStringConst(x.Rhs[i]) {
						continue
					}
					mxcAssigns = append(mxcAssigns, sel)
				}
			}
		case *ast.CompositeLit:
			if !isAvatar(x) {
				return true
			}
			_, hasHash := litField(x, "Hash")
			if target, ok := targets[x]; ok {
				litFor[types.ExprString(target)] = built{x, hasHash}
			}
			mxc, hasMXC := litField(x, "MXC")
			// A constant MXC is a fixed avatar, which never needs a later update to get through.
			if !hasMXC || hasHash || isStringConst(mxc.Value) {
				return true
			}
			if rm, ok := litField(x, "Remove"); ok {
				if remove, _ := constBool(info, rm.Value); remove {
					return true
				}
			}
			noHash = append(noHash, mxc)
		}
		return true
	})
	const msg = "avatar has an MXC but no Hash; bridgev2 skips the update when the hash is unchanged, so later avatar changes never reach Matrix. Set Hash, e.g. sha256 of the remote avatar ID or URL"
	for _, kv := range noHash {
		set := false
		for lit, t := range targets {
			if v, ok := litField(lit, "MXC"); ok && v == kv {
				set = hashSet(lit, types.ExprString(t))
			}
		}
		if set {
			continue
		}
		report(pass, kv, MC001, msg)
	}
	for _, sel := range mxcAssigns {
		target := types.ExprString(sel.X)
		b, ok := litFor[target]
		// Only avatars built in this function: one passed in or returned by a helper may already have a hash.
		if !ok || b.hasHash || hashSet(b.lit, target) {
			continue
		}
		report(pass, sel, MC001, msg)
	}
}

var inlineMediaTypes = map[string]bool{"m.image": true, "m.video": true, "m.audio": true}

func isInlineMediaType(info *types.Info, e ast.Expr) bool {
	s, _ := constString(info, e)
	return inlineMediaTypes[s]
}

func isMessageContent(info *types.Info, e ast.Expr) bool {
	return isNamed(info.TypeOf(e), pathEvent, "MessageEventContent")
}

// checkMediaInfo implements MC003: image, video and audio content built in a function that never gets an
// Info on any path to the end of the function. Clients use info.mimetype to pick a renderer and name cached
// files, so a GIF without it shows as a still photo and iOS saves voice notes as unplayable .bin files.
func checkMediaInfo(pass *analysis.Pass, body *ast.BlockStmt) {
	info := pass.TypesInfo
	targets := literalTargets(infoFor(pass), body)
	// Locals that start as content literals without Info, keyed by variable.
	fresh := map[types.Object]*ast.CompositeLit{}
	for lit, target := range targets {
		if !isMessageContent(info, lit) {
			continue
		}
		if _, ok := litField(lit, "Info"); ok {
			continue
		}
		if obj := localVar(info, body, target); obj != nil {
			fresh[obj] = lit
		}
	}
	type source struct {
		node ast.Node
		obj  types.Object // nil for a literal that isn't stored in a local
		lit  *ast.CompositeLit
	}
	var sources []source
	hasURL := map[types.Object]bool{}
	inspectFunc(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				sel, ok := unparen(lhs).(*ast.SelectorExpr)
				if !ok || !isMessageContent(info, sel.X) {
					continue
				}
				id, ok := unparen(sel.X).(*ast.Ident)
				if !ok {
					continue
				}
				obj := info.ObjectOf(id)
				if _, ok := fresh[obj]; !ok {
					continue
				}
				switch sel.Sel.Name {
				case "URL", "File":
					hasURL[obj] = true
				case "MsgType":
					if len(x.Lhs) == len(x.Rhs) && isInlineMediaType(info, x.Rhs[i]) {
						sources = append(sources, source{node: x, obj: obj})
					}
				}
			}
		case *ast.CompositeLit:
			if !isMessageContent(info, x) {
				return true
			}
			mt, ok := litField(x, "MsgType")
			if !ok || !isInlineMediaType(info, mt.Value) {
				return true
			}
			if _, ok := litField(x, "Info"); ok {
				return true
			}
			_, url := litField(x, "URL")
			_, file := litField(x, "File")
			var obj types.Object
			if target, ok := targets[x]; ok {
				obj = localVar(info, body, target)
			}
			if obj != nil {
				if url || file {
					hasURL[obj] = true
				}
				sources = append(sources, source{node: x, obj: obj, lit: x})
			} else if url || file {
				sources = append(sources, source{node: x, lit: x})
			}
		}
		return true
	})
	if len(sources) == 0 {
		return
	}
	for _, src := range sources {
		if src.obj != nil && !hasURL[src.obj] {
			continue
		}
		if src.obj == nil && !anonymousContentDropsInfo(pass, body, src.lit) {
			continue
		}
		if src.obj != nil && infoReachable(pass, infoFor(pass).flow(body), src.node, src.obj) {
			continue
		}
		report(pass, src.node, MC003, "image, video or audio content without Info on any path; clients need info.mimetype (and w/h for images and video) to render it and name cached files")
	}
}

// localVar returns the variable target names when it's declared in body, or nil.
func localVar(info *types.Info, body *ast.BlockStmt, target ast.Expr) types.Object {
	if id := identOf(target); id != nil {
		if v, ok := info.ObjectOf(id).(*types.Var); ok && v.Pos() >= body.Pos() && v.Pos() < body.End() {
			return v
		}
	}
	return nil
}

// anonymousContentDropsInfo reports whether a content literal that isn't stored in a local can't get an
// Info later: it isn't a call argument and nothing in the function assigns any content's Info.
func anonymousContentDropsInfo(pass *analysis.Pass, body *ast.BlockStmt, lit *ast.CompositeLit) bool {
	passed := anyNode(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		return ok && slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return compositeOf(arg) == lit })
	})
	return !passed && !assignsField(pass.TypesInfo, body, "Info", func(t types.Type) bool { return isNamed(t, pathEvent, "MessageEventContent") })
}

// infoReachable reports whether any statement reachable from src sets obj's Info, hands obj (or its
// Info) to a call, or replaces obj.
func infoReachable(pass *analysis.Pass, ff *funcFlow, src ast.Node, obj types.Object) bool {
	info := pass.TypesInfo
	isObj := func(e ast.Expr) bool { return refersTo(info, e, obj, "Info") }
	sets := func(n ast.Node) bool {
		return anyNode(n, func(m ast.Node) bool {
			switch x := m.(type) {
			case *ast.AssignStmt:
				return slices.ContainsFunc(x.Lhs, func(lhs ast.Expr) bool {
					lhs = unparen(lhs)
					if id, ok := lhs.(*ast.Ident); ok && info.ObjectOf(id) == obj && !containsNode(x, src) {
						return true
					}
					for sel, ok := lhs.(*ast.SelectorExpr); ok; sel, ok = unparen(sel.X).(*ast.SelectorExpr) {
						if sel.Sel.Name == "Info" && isObj(sel.X) {
							return true
						}
					}
					return false
				})
			case *ast.CallExpr:
				return slices.ContainsFunc(x.Args, isObj)
			}
			return false
		})
	}
	at, ok := ff.pointOf(src)
	if !ok {
		return true
	}
	return sets(at.block.Nodes[at.index]) || ff.after(at, func(n ast.Node) flowStep {
		if sets(n) {
			return flowFound
		}
		return flowNext
	})
}

// checkGIFCapability implements MC002: Beeper clients only enable their GIF picker when the room features
// list fi.mau.gif, so a bridge that accepts image/gif images but never declares it hides a working feature.
func checkGIFCapability(pass *analysis.Pass) {
	info := pass.TypesInfo
	declaresGIF := false
	var gifEntries []ast.Node
	inspectFiles(pass, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			declaresGIF = declaresGIF || isPkgFunc(info.Uses[x], pathEvent, "CapMsgGIF")
		case *ast.BasicLit:
			declaresGIF = declaresGIF || isConstString(info, x, "fi.mau.gif")
		case *ast.CompositeLit:
			if !isNamed(info.TypeOf(x), pathEvent, "FileFeatureMap") {
				return true
			}
			for _, elt := range x.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok || !isConstString(info, kv.Key, "m.image") {
					continue
				}
				if entry := gifMimeEntry(pass, kv.Value); entry != nil {
					gifEntries = append(gifEntries, entry)
				}
			}
		}
		return true
	})
	if declaresGIF {
		return
	}
	for _, e := range gifEntries {
		report(pass, e, MC002, "image capabilities accept image/gif but no room features declare event.CapMsgGIF (fi.mau.gif), so clients keep their GIF picker disabled")
	}
}

// gifMimeEntry returns the "image/gif" entry of a supported image FileFeatures value, following
// MimeTypes to a package-level map variable.
func gifMimeEntry(pass *analysis.Pass, e ast.Expr) ast.Node {
	info := pass.TypesInfo
	lit := compositeOf(e)
	if lit == nil {
		return nil
	}
	mt, ok := litField(lit, "MimeTypes")
	if !ok {
		return nil
	}
	mimes := compositeOf(mt.Value)
	if mimes == nil {
		mimes = compositeOf(infoFor(pass).initOf(usedObj(info, mt.Value)))
	}
	if mimes == nil {
		return nil
	}
	for _, elt := range mimes.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok || !isConstString(info, kv.Key, "image/gif") {
			continue
		}
		if n, ok := constInt(info, kv.Value); ok && n > 0 {
			return kv
		}
	}
	return nil
}
