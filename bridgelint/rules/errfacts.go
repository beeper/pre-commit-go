package rules

import (
	"fmt"
	"go/ast"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// errSummary is the cross-package summary of what a function's trailing error result can be. It lets
// errflow see through calls into other packages of the same module (message converters, the bridge's own
// network library) instead of guessing from the signature.
type errSummary struct {
	Kind       errKind
	Msg        string
	CalleePkg  string // package name of the raw origin, for messages
	CalleeName string // function name of the raw origin, for messages
	FormatsErr bool
	// FormatsStatus is set when the error formats a network status code into its text.
	FormatsStatus bool
	// Typed is set when the raw origin is a value of a network library's own error type.
	Typed    bool
	Statuses bool // the function returns bridgev2 statuses itself, so its errors are meant for the bridge
	// Complete is set when every error the function returns was classified, so Kind says everything it
	// can return.
	Complete bool
	// Set is unset for a function that has nothing worth passing on under this reading.
	Set bool
}

func (s errSummary) String() string {
	kind := map[errKind]string{errConstructed: "constructed", errRaw: "raw", errJoin: "join", errUnrecognised: "unrecognised"}[s.Kind]
	return fmt.Sprintf("%s msg=%q callee=%s.%s statuses=%t complete=%t", kind, s.Msg, s.CalleePkg, s.CalleeName, s.Statuses, s.Complete)
}

// errReading is a way of reading a function's errors. The analyzers that report on them each have
// their own: they differ in which functions the bridge has declared as mappers, and direct media in what
// counts as a mapped error at all.
type errReading int

const (
	readStatus errReading = iota // message statuses (MSS)
	readLogin                    // login and provisioning (LP)
	readState                    // bridge states (BS)
	readMedia                    // direct media (DM)
	numReadings
)

var errReadingNames = [numReadings]string{"status", "login", "state", "media"}

// errFact is the summary of a function's error result under each reading that has one.
type errFact struct{ S [numReadings]errSummary }

func (*errFact) AFact() {}

func (f *errFact) String() string {
	var parts []string
	for r, s := range f.S {
		if !s.Set || slices.Contains(f.S[:r], s) {
			continue
		}
		names := []string{errReadingNames[r]}
		for q := r + 1; q < len(f.S); q++ {
			if f.S[q] == s {
				names = append(names, errReadingNames[q])
			}
		}
		parts = append(parts, strings.Join(names, ",")+"("+s.String()+")")
	}
	return strings.Join(parts, " ")
}

// ErrAnalyzer summarises what the error result of every function can be, once per package, for the
// analyzers that report on it, and passes the summaries to importers as facts. Readings with the same
// settings share one computation: unless the bridge configures mappers, that's one for message statuses,
// login and bridge states, and one for direct media.
var ErrAnalyzer = &analysis.Analyzer{
	Name:       "bridgelinterr",
	Doc:        "summarises the errors functions return (used by the error rules; reports nothing)",
	Run:        runErr,
	Requires:   []*analysis.Analyzer{NetAnalyzer},
	ResultType: reflect.TypeOf((*errFlows)(nil)),
	FactTypes:  []analysis.Fact{new(errFact)},
}

type errFlows [numReadings]*errFlow

// errFlowFor returns the error flow of the package for one reading. Each caller gets its own copy, since
// the analyzers run concurrently and a flow keeps track of what it's in the middle of following.
func errFlowFor(pass *analysis.Pass, reading errReading) *errFlow {
	ef := *pass.ResultOf[ErrAnalyzer].(*errFlows)[reading]
	ef.visiting, ef.deferCache = map[*ast.FuncDecl]bool{}, map[ast.Node]bool{}
	return &ef
}

func runErr(pass *analysis.Pass) (any, error) {
	pi := infoFor(pass)
	cfg := ConfigFor(pass)
	flows := &errFlows{
		readStatus: newErrFlow(pass, pi, cfg, cfg.StatusMappers),
		readLogin:  newErrFlow(pass, pi, cfg, cfg.LoginMappers),
		readState:  newErrFlow(pass, pi, cfg, nil),
		readMedia:  newErrFlow(pass, pi, cfg, nil).forDirectMedia(),
	}
	// same maps each reading to the first one that summarises functions the same way.
	var same [numReadings]errReading
	for r, ef := range flows {
		ef.reading, ef.factPass = errReading(r), pass
		if pass.Module != nil {
			ef.modulePath = pass.Module.Path
		}
		same[r] = errReading(r)
		for q, other := range flows[:r] {
			if ef.directMedia == other.directMedia && slices.Equal(ef.mappers, other.mappers) {
				same[r] = errReading(q)
				break
			}
		}
	}
	if pass.TypesInfo == nil || pass.Module == nil || pass.Module.Path == "" {
		return flows, nil
	}
	for obj, fd := range pi.decls {
		sig, _ := obj.Type().(*types.Signature)
		idx := errorResultIndex(sig)
		if idx < 0 {
			continue
		}
		var fact errFact
		export := false
		for r, ef := range flows {
			if same[r] != errReading(r) {
				fact.S[r] = fact.S[same[r]]
				continue
			}
			fact.S[r] = ef.summarise(obj, fd, sig, idx)
			export = export || fact.S[r].Set
		}
		if export {
			pass.ExportObjectFact(obj, &fact)
		}
	}
	return flows, nil
}

func (ef *errFlow) summarise(obj *types.Func, fd *ast.FuncDecl, sig *types.Signature, idx int) errSummary {
	s := errSummary{Statuses: ef.returnsStatuses(fd, sig, idx)}
	o := ef.funcOrigin(fd, idx, ef.cfg.HelperDepth)
	if o.bad() {
		s.Kind, s.Msg, s.FormatsErr, s.FormatsStatus, s.Typed = o.kind, o.msg, o.formatsErr, o.formatsStatus, o.typed
		s.CalleePkg, s.CalleeName = o.calleePkgName(), o.calleeFuncName()
	}
	s.Complete = o.kind != errUnknown && !o.partial
	// A complete summary only changes anything for a function that reaches the network: the rest
	// can't return a network error either way.
	s.Set = s.Kind != errUnknown || s.Statuses || s.Complete && ef.net.mightReach(obj, true)
	return s
}

// returnsStatuses reports whether fd itself returns bridgev2 message statuses or RespErrors (directly,
// or wrapped with fmt.Errorf), like a message converter does.
func (ef *errFlow) returnsStatuses(fd *ast.FuncDecl, sig *types.Signature, idx int) bool {
	found := false
	inspectFunc(fd.Body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || found || len(ret.Results) != sig.Results().Len() {
			return !found
		}
		e := unparen(ret.Results[idx])
		if call, ok := e.(*ast.CallExpr); ok && isPkgFunc(calleeObj(ef.info, call), "fmt", "Errorf") {
			for _, arg := range call.Args[1:] {
				if ef.isStatusExpr(arg) {
					found = true
				}
			}
			return !found
		}
		found = ef.isStatusExpr(e)
		return !found
	})
	return found
}

func (ef *errFlow) isStatusExpr(e ast.Expr) bool {
	e = unparen(e)
	if t := ef.info.TypeOf(e); t != nil && (isNamed(t, pathBridgev2, "MessageStatus") || isRespErrorType(t)) {
		return true
	}
	var id *ast.Ident
	switch x := e.(type) {
	case *ast.SelectorExpr:
		id = x.Sel
	case *ast.Ident:
		id = x
	default:
		return false
	}
	v, ok := ef.info.Uses[id].(*types.Var)
	return ok && v.Pkg() != nil && v.Pkg().Path() == pathBridgev2
}

// inModule reports whether path is another package of the module being linted. Those packages are
// analysed from source, so their summaries are used instead of the network-package heuristic.
func (ef *errFlow) inModule(path string) bool {
	if ef.factPass == nil || ef.modulePath == "" || path == ef.pi.pass.Pkg.Path() {
		return false
	}
	return path == ef.modulePath || strings.HasPrefix(path, ef.modulePath+"/")
}

// importedOrigin returns the origin of an error returned by f, a function in another package of the
// module.
func (ef *errFlow) importedOrigin(f *types.Func, call *ast.CallExpr) errOrigin {
	var fact errFact
	if s := &fact.S[ef.reading]; !ef.factPass.ImportObjectFact(f, &fact) || !s.Set {
		if ef.net.mightReach(f, true) {
			return errOrigin{kind: errRaw, node: call, callee: f}
		}
		return errOrigin{kind: errInternal}
	}
	s := fact.S[ef.reading]
	via := f.Pkg().Name() + "." + f.Name()
	if s.Kind == errUnrecognised {
		return errOrigin{kind: s.Kind, node: call, msg: s.Msg, calleePkg: s.CalleePkg, via: via}
	}
	if !s.Statuses {
		// A library function: any network error escaping it is a library error as far as the bridge is
		// concerned, even if the library wrapped it or built it itself. Errors the library builds without
		// touching the network are internal invariants, and so are the fixed errors of a function whose
		// returns are all accounted for, like a converter that logs a failed upload and returns
		// ErrUploadFailed.
		switch {
		case s.Kind == errRaw, s.Kind == errConstructed && s.CalleeName != "":
			// A library's own error type is also how parsers fail, so it only counts from a function
			// that reaches the network.
			if s.Typed && !ef.net.mightReach(f, true) {
				return errOrigin{kind: errInternal}
			}
			return errOrigin{kind: errRaw, node: call, callee: f}
		case s.Complete && !s.FormatsErr:
			return errOrigin{kind: errInternal}
		case ef.net.mightReach(f, true):
			return errOrigin{kind: errRaw, node: call, callee: f}
		}
		return errOrigin{kind: errInternal}
	}
	kind := s.Kind
	if kind == errUnknown && s.Complete {
		kind = errInternal
	}
	return errOrigin{
		kind:          kind,
		partial:       !s.Complete,
		node:          call,
		msg:           s.Msg,
		calleePkg:     s.CalleePkg,
		calleeFn:      s.CalleeName,
		formatsErr:    s.FormatsErr,
		formatsStatus: s.FormatsStatus,
		typed:         s.Typed,
		via:           via,
	}
}
