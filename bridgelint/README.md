# bridgelint

`bridgelint` checks [mautrix bridgev2](https://pkg.go.dev/maunium.net/go/mautrix/bridgev2) bridges for
error-reporting and reliability mistakes that tend to repeat across bridges: Matrix handlers that return
bare errors, login errors that turn into a 500, direct media errors that turn into a 404, bridge states
with raw error text or the wrong user action, background loops that fail silently, and a few general Go
reliability problems.

It's type-aware: functions are classified by the bridgev2 interface their receiver implements
(`NetworkAPI`, `LoginProcess*`, `NetworkConnector`, `DirectMediableNetwork`), not by name.

It's a best-practices linter, so it prefers missing a problem to flagging correct code. Rules only fire
on patterns that are wrong wherever they appear; heuristics that need knowledge of the protocol or the
author's intent aren't included. If a rule needs suppression comments to be usable on a bridge, fix the
rule.

## Usage

```sh
go install github.com/beeper/pre-commit-go/bridgelint@latest
bridgelint ./...            # errors and warnings; exits 1 if there are errors
bridgelint -verbose ./...   # also show info-level findings
bridgelint -fix ./...       # apply the autofixes for the findings shown
bridgelint -rules           # list rules
```

As a pre-commit hook:

```yaml
- repo: https://github.com/beeper/pre-commit-go
  rev: <version>
  hooks:
    - id: bridgelint
      # args: [-baseline=bridgelint.baseline.json]
```

The hook runs on the whole module (`./...`) whenever a Go file changes, because the rules need type
information from every package.

`bridgelint` runs itself as a `go vet` tool (`go vet -vettool=bridgelint -json`), so each package is
analysed in its own process, in dependency order, with what's learned about its functions passed to
importers through the build cache. Packages that haven't changed aren't analysed again.

### Severity

- `error` findings fail the run.
- `warning` findings are reported but don't fail it.
- `info` findings only show with `-verbose`.

The exit code is 1 when there are error findings, and 2 when the linter itself or `go vet` fails (a
package that doesn't build, for example).

Severities can be changed per rule in the config, so a new rule can start as a warning while a bridge
burns down existing hits.

### Baselines

To adopt bridgelint on a bridge with existing findings:

```sh
bridgelint -baseline=bridgelint.baseline.json -write-baseline ./...
bridgelint -baseline=bridgelint.baseline.json ./...   # only reports findings not in the baseline
```

Findings are matched by rule, file (relative to the module root, so it works from any directory) and a
hash of the normalised source line, so they survive unrelated edits that move lines around.

### Suppressing a finding

This should be rare. Put a comment on the line, or the line above:

```go
//bridgelint:ignore BS002 removed-from-team is deliberately left on the RELOGIN default
```

A reason is required. An ignore without rule IDs or without a reason is reported as `BL000`.

Rules marked "name heuristic" in the tables below have no type information to work from: a cursor field
or a stopping method is only recognisable by its name. They're warnings for that reason, and shouldn't
be promoted to errors. Every other rule matches on types, and no rule matches on source text.

Errors are followed through same-package helpers, so a mapper that returns `WrapErrorInStatus(...)` or a
`RespError` is recognised automatically. Mappers that sometimes return the error unchanged can be listed
in `status_mappers`/`login_mappers` in the config.

### How values are followed

Every rule that depends on the order things happen in works from the function's control flow graph, not
from where statements sit in the file:

- A variable holds the assignments that can reach the place it's used. An error assigned in one branch
  of an `if` is still what's returned after it when the other branch doesn't replace it, and a value
  that's overwritten before the return isn't.
- A branch says something about a value until the value is assigned again. After
  `if err != nil { return ... }` the error is nil, under `if errors.Is(err, status)` it contains the
  status, and in the `else` of `if code == 401` the session wasn't rejected. `&&`, `||` and `!` are taken
  apart, and an early return counts like an `else`.
- A naked return returns what its named results hold there.
- A deferred closure that replaces every error that isn't nil decides what the caller gets, so what it
  assigns is classified in place of the return statements. One that replaces only some errors adds to
  them.
- Same-package helpers are followed up to `helper_depth` calls deep. The login rules also follow a
  helper's parameters to the arguments it was called with. The error rules don't: a mapper that passes on
  the errors it doesn't recognise would be reported at every call.

Which branch a statement is written in is still read from the source where that's the question, as for
a `default` that rejects an unknown login flow (LP001) or a change `GetCapabilities` only makes sometimes
(GR011).

### Configuration

`bridgelint` reads the nearest `.bridgelint.yaml` above each package (stopping at `go.mod`), or the file
given with `-config`. Everything is optional, and unknown keys, rule IDs and severities are errors:

```yaml
error_prefix: slack                      # BS004: codes must look like slack-<reason>
code_format_allowlist: ["slack-%s"]      # BS004: fmt.Sprintf formats known to be bounded
status_mappers: [wrapSendError]          # MSS001: functions whose result is a proper status
login_mappers: [wrapLoginError]          # LP001: functions whose result is a proper RespError
classifiers: [slackAPIErrorCode]         # MSS001: typed error-code accessors
auth_errors: [slack.ErrInvalidAuth]      # BS010, BS011: the library's rejected-session sentinels
network_packages:                        # packages whose functions all count as reaching the network (see below)
  - github.com/slack-go/slack
  - go.mau.fi/mautrix-slack/pkg/...
disconnect_events:                       # BS009: event types that signal a dropped connection
  github.com/slack-go/slack: ["*DisconnectedEvent", "*FatalConnectionErrorEvent"]
helper_depth: 3                          # how far errors are followed through same-package helpers
disable: [GR009]
severity:
  BS005: info
```

`disconnect_events` adds to the built-in entries for discordgo and slack-go; an empty list turns a
library's check off.

An error counts as a raw network error when it comes from a function that can reach the network.
bridgelint follows calls from source through every package the bridge depends on, except the standard
library, bridgev2 and `go.mau.fi/util`, down to these standard library calls:

- an HTTP round trip: `Do`/`RoundTrip` taking a `*Request` with net/http's fields on any client (net/http
  or a fork like fhttp, whose transports send from goroutines), and `http.Get` and friends;
- a dial in `net` or `crypto/tls`;
- a read or write on a `net` or `crypto/tls` connection.

Calls through interfaces declared outside the standard library are resolved against the implementations
visible from the calling package, so a library's transport interface resolves once the bridge imports
the implementation. Goroutines count when the function waits on a channel they send to. Function
literals count when they're called or passed to a call, not when they're stored, and so do functions and
methods passed to a call by name (`retry(ctx, c.send)`).

Libraries that keep a persistent connection usually write to it in ways that can't be followed without
tracking values: through a `bufio.Writer` around the connection (websocket libraries), a chain of func
values (MTProto), or an interface whose implementation the library can't see. So a function also counts
when it takes a `context.Context`, belongs to a network library or the module being linted, and makes
one of these calls: a context-taking call through a func value or through an interface with no visible
implementation, or a read or write on a `bufio.Reader`/`Writer` kept in a struct field. A call through
one of the function's own parameters doesn't count, since what's passed in is followed where it's
passed: a transaction helper `withTx(ctx, fn)` is as visible as the literals given to it. Neither does a
call through an interface declared in a bridge package (one that imports bridgev2): those are the
bridge's own seams, like a message store wired up in `main`, not a library's transport. A network
library is a package that has functions reaching the network, or imports one. A context-taking helper
that doesn't do any of this (an audio converter, a database layer) never counts.

Functions in the module that return bridgev2 statuses themselves, like message converters, are followed
instead, so the statuses they return count as mapped. So are functions in the module whose every return
can be classified: a converter that logs a failed upload and returns a fixed `ErrUploadFailed` doesn't
return a network error, even though it reaches the network. One with returns that can't be classified
(a naked return, an error read from a field) still counts as returning whatever the network gives it.
Package-level error values count as network errors when their package is a network library.

Set `network_packages` to make every function in a package count as reaching the network. A module
whose path has no dot (`module bridge`) is treated like the standard library and isn't followed, so it
gets fewer findings.

Plain `errors.New`/`fmt.Errorf` errors that don't wrap a network error are treated as internal
invariants (bad portal IDs, impossible states) and aren't reported, except when `CreateLogin` returns
one to reject a flow ID (LP001). Error rules don't match on error message text.

Returns inside a function literal aren't followed, so a handler that does its work in a closure
(`return c.withLock(func() error { ... })`) isn't checked.

Rules that depend on newer bridgev2 behaviour check the module's `maunium.net/go/mautrix` version (from
`go list -m`) and stay quiet when the pinned version doesn't have it. A local checkout (a filesystem
`replace` or a `go.work` module) is judged by the commit time of its git `HEAD`.

## Rules

### Message statuses (MSS)

Matrix handlers are the `HandleMatrix*`/`PreHandleMatrix*` methods of a `NetworkAPI` implementation.
Their errors become message statuses, and a bare error becomes `FAIL_RETRIABLE` with no message.
`HandleMatrixReadReceipt`, `HandleMatrixTyping` and `HandleMatrixViewingChat` are skipped, since bridgev2
only logs their errors.

| Rule | Severity | Flags |
|---|---|---|
| MSS001 | error | A handler returns a network error unmapped: as is, or wrapped in `fmt.Errorf`, directly or through a same-package helper. When the package has a typed error classifier the handler doesn't call, the message names it: a `func(error) string/int` with Code, Kind, Class, Reason or Status as a word of its name, like `slackErrorCode` or `codeOf`, that calls `errors.As`, or one listed in `classifiers`. |
| MSS002 | error | A permanent rejection stays retriable: `ErrorReason` `Unsupported`/`NoPermission` without `WithStatus(event.MessageStatusFail)`. |
| MSS003 | warning | Raw error text shown to users: `WithErrorAsMessage()` on a library error or on `fmt.Errorf` that formats another error or status code, or `WithMessage(err.Error())`. |
| MSS004 | warning | `WithIsCertain(true)` on a timeout: `context.DeadlineExceeded`, `os.ErrDeadlineExceeded` or `net.Error.Timeout()`. A library's own timeout error isn't recognised. |
| MSS005 | info | A `MessageStatus` literal with a message and certainty but no `ErrorReason` (`WrapErrorInStatus` already defaults it to `GenericError`). |

### Bridge states (BS)

`LOGGED_OUT` means the user logged out on purpose, so it isn't treated as an error state.

| Rule | Severity | Flags |
|---|---|---|
| BS001 | info | An explicit `UserActionRelogin` on `BAD_CREDENTIALS`, when the pinned mautrix already defaults to it (after v0.32.0). |
| BS002 | warning | A restriction code that isn't `BAD_CREDENTIALS` with `RESTART` (the user fixes it in the app or at a URL, then the bridge is restarted) or `OPEN_NATIVE` (the bridge recovers by itself once the user fixes it in the app). Which of the two is right depends on the bridge, so there's no autofix. A restriction code contains one of these whole words (the code is split on anything that isn't a letter or digit): ban(ned), suspend(ed), suspension, restrict(ed), restriction, lock(ed), lockout, checkpoint, consent, challenge, disabled, deactivate(d), or the pairs access-denied, not-offered. It's a warning because it matches words in the code. |
| BS003 | error | `Message` built from `err.Error()` or `fmt.Sprintf(..., err)`. `Error()` on the bridge's own error types (declared in the package, or in a package of the module that isn't a network library) doesn't count. Warning when the code has a `BridgeStateHumanErrors` entry, since the text is then silently discarded. |
| BS004 | error | An error state with no `Error` code, a code that doesn't match `<error_prefix>-<reason>`, or a code built with `fmt.Sprintf`. Fields set through the variable while it still holds the literal count, and a state whose address is passed to other code isn't reported as missing a code. |
| BS005 | warning | A code with no `Message` and no `BridgeStateHumanErrors` entry in the package or the packages it imports. |
| BS009 | warning | An event-handler type switch for a configured library with no case for its disconnect events. The switch is recognised by its case types being named like events, a name heuristic. |
| BS010 | warning | `TRANSIENT_DISCONNECT` reached only after a check for a rejected session: a comparison against 401 or 403 (`http.StatusUnauthorized` and friends included, since they're constants), or `errors.Is`/`errors.As` against one of the `auth_errors`. A negated check (`!= 401`, `!errors.Is`) guards its `else` branch. |
| BS011 | warning | `BAD_CREDENTIALS` for every connect error: in a `default`/`else` branch whose condition tells errors apart without checking for a rejected session, or for any error from a network call (directly under `if err != nil`, or in the `else` of `if err == nil`). |

### Login and provisioning (LP)

Login methods are the methods of `LoginProcess*` implementations plus `NetworkConnector.CreateLogin`.
Provisioning methods are `ResolveIdentifier`, `CreateGroup`, `CreateChatWithGhost`, `SearchUsers`,
`GetContactList` and `HandleMatrixViewLimitedMedia`. A plain error from these becomes a bare 500 `M_UNKNOWN`.

Clients retry 429 and 502-504 automatically, and login and provisioning requests must not be retried
behind the user's back, so `RespError`s never use those statuses. Rate limits are `M_LIMIT_EXCEEDED` with
400, and upstream failures are 500. A `RespError` is read the same way however it's built: a literal, a
`mautrix.M*` variable, `WrapRespErr` or `WrapRespErrManual`, with the `With...()` calls chained on it, and
the status that counts is the last one set. A chain that calls `WithCanRetry(true)` (direct media waiting on a
phone, for example) asks for retries deliberately and isn't reported, and neither is a `RespError` in a
direct media `Download`, which is safe to retry.

| Rule | Severity | Flags |
|---|---|---|
| LP001 | error | A login or provisioning method returns a network error instead of a `bridgev2.RespError`, or `CreateLogin` returns a plain error directly in the `default` of a `switch` on the flow ID or in an `if` on it. Other plain errors aren't reported: nothing distinguishes bad input from an internal invariant. |
| LP002 | error | A `RespError` with status 429, 502, 503 or 504, including `mautrix.MLimitExceeded` without `WithStatus` (429 by default) once it has a method called on it, is converted or is passed to `WrapRespErr`. Autofix sets 400 when the code is `M_LIMIT_EXCEEDED`. |
| LP004 | warning | A `RespError` status copied from a network error code (`StatusCode: te.Code`). |
| LP005 | warning | A `RespError` literal without `StatusCode`, which is sent as 500. For a standard Matrix code the finding names the `mautrix` variable that has its status and carries LP007's autofix. A literal passed as an `any` argument, like the body of `exhttp.WriteJSONResponse(w, status, body)`, isn't reported, since the writer sets the status. |
| LP007 | info | A `RespError` literal for a standard Matrix code; use `mautrix.MLimitExceeded.WithMessage(...)` and friends so the status can't drift from the code. Autofix rewrites it (not `&RespError{...}`), with 400 for `M_LIMIT_EXCEEDED`. A literal with no status is LP005. In a login method, a literal that would send 404 isn't pointed at `mautrix.MNotFound`, since a 404 there is LP011. |
| LP008 | info | A login method re-checks a submitted field against the same regex as the field's `Pattern`. |
| LP009 | warning | A `RespError` literal or `WrapRespErrManual` code ending in `.LOGIN_CANCELLED`, `.LOGIN_TIMED_OUT` or `.LOGIN_DISCONNECTED` when the pinned bridgev2 exports the shared `ErrLoginCancelled`, `ErrLoginTimedOut` or `ErrLoginDisconnected`. Clients and analytics match the shared codes, so use `bridgev2.ErrLoginX.WithMessage(...)`. Autofix rewrites a value literal. |
| LP010 | info | A login step's `[]LoginInputDataField` literal has an identifier (username, email or phone number) and a password field, and one of them has no `AutofillDomain`, when the pinned bridgev2 has the field. Without a domain, password managers tie the fields to the client's own domain and offer the user's Beeper credentials. A step with a URL, domain or select field, a package with a URL or domain field anywhere (a server the user picks), and a package that assigns `AutofillDomain` outside a literal aren't reported, and neither is a password field on its own, which is often a PIN, token or backup code. |
| LP011 | warning | A login method returns a `RespError` sent as 404: a literal, `mautrix.MNotFound`, `WrapRespErr`/`WrapRespErrManual`, `WithStatus(404)` or a wrap of one with `%w`. The returned value is followed as described above, and reported when everything it can hold is one: every assignment that reaches the return, and every non-nil return of a same-package helper. bridgev2 answers a login ID it doesn't know with 404, so clients read a 404 from a login step as the login having expired. Re-issue the step for a fixable mistake, or use another 4xx. Mappers that return 404 for only some upstream errors aren't reported, and neither are provisioning methods, where 404 is right for an unknown user. |
| LP012 | info | A `RespError` a login method can return has no login error kind, when the pinned mautrix has `LoginErrorKind`: a literal without the field, a standard `mautrix.M*` error, `WrapRespErrManual`, or `WrapRespErr` with a target that has none, with no `WithLoginErrorKind` on the way. Each value is followed back to where it's built and reported there once: through package-level variables, local variables (the assignments that reach the return, unless the variable's address is taken; `mapped = mapped.WithMessage(...)` keeps the kind `mapped` had), the first `%w` operand of `fmt.Errorf` (the one clients get), and same-package helpers up to `helper_depth` with their parameters bound to the call's arguments, so each branch of a mapper is checked on its own. A deferred closure that replaces every non-nil error is followed instead of the return statements. bridgev2's own errors aren't reported, since the framework decides their kind, and neither are variables from other packages, package-level variables changed outside their declaration (assigned, in whole or in part, or with their address taken), packages that set `LoginErrorKind` outside a literal, or errors only provisioning methods return. Plain errors are sent with the internal kind. It's info because some failures fit no kind, like a request that failed for a reason the bridge can't tell, and are right to leave untagged. Raise it per bridge with `severity` once every error is tagged. |
| LP013 | warning | A login process's `Start`, `StartWithOverride` or `StartWithParams` reaches the network and then returns a step the bridge could have built without it: a `bridgev2.LoginStep` whose `Type` is a constant other than `LoginStepTypeDisplayAndWait` or `LoginStepTypeWebAuthn`. Clients call `Start` to show a flow's first step, possibly next to other flows the user may pick instead, so the request belongs in `SubmitUserInput`, `SubmitCookies` or `Wait`. The check is per path, through the control flow graph: a QR or pairing code fetched before returning a display-and-wait step is fine, and a form returned on a branch that makes no request isn't reported even if another branch dials, while implementing `Wait` exempts nothing. Steps are followed through literals, package-level and local variables (not ones whose `Type` is set later or whose address is taken) and same-package helpers, which carry their own paths, so a helper that returns a form or makes a request and returns a QR code is judged by which comes after the request. A step from another package, a field or a parameter is unknown and never reported. Network calls are the ones that reach the network as above through calls the function makes itself: callbacks it hands over (a dial or handshake func given to a client constructor), goroutines and deferred calls don't count, and neither does the bridgev2 proxy lookup. A `StartWithOverride` that validates saved credentials before falling back to a form is reported. A start method that only hands off to another reported one isn't reported again. |

### Direct media (DM)

Direct media is served by bridgev2's media proxy, which calls the `Download` method of the
`DirectMediableNetwork` implementation and turns its error into the response: a `mautrix.RespError` is
sent as is (so is a `bridgev2.RespError`, or a pointer to one, since mautrix v0.32.0, but never a
pointer to a `mautrix.RespError`), an error passing `exhttp.IsNetworkError` is sent as 502, and anything
else as 404 "Media not found". Clients treat a 404 as the media being gone for good, so an upstream 401,
429 or 503 returned as a plain or library error breaks the media permanently.

Errors from an HTTP client (`Do`, `Get`, `Head`, `Post` and `PostForm` on a `Client` in net/http or a
fork like fhttp, and net/http's `Get` and friends) are all `*url.Error`s, which the proxy sends as 502,
so they can be returned as is or wrapped with `%w`. Errors from any other function that reaches the
network are reported: a library call's error can be a transport error or an upstream rejection, and
nothing at the return tells them apart. An error the function has already found not to be the
library's error type isn't reported: in the branch of an `errors.As`/`errors.AsType` check that didn't
match, in a later case (or the `default`) of a tagless `switch` with the check as an earlier case, or
after a check whose matching branch returns. What's left is what the author chose to pass on, unless the
error was assigned again after the check, as when retrying after a refresh. In a network library of the
module (a package that doesn't import bridgev2), a value of the library's own error type counts as a
library error when the function returning it reaches the network, since that's how status errors are
usually returned. When the pinned mautrix is older than v0.32.0, the proxy sends transport errors as 404
too, and they're reported as well. When the pinned version is unknown, they aren't.

The media proxy's own errors, like `mediaproxy.ErrInvalidMediaIDSyntax` for an ID that can't be parsed,
aren't reported. Errors returned from a `GetMediaResponseFile` callback aren't checked: they're returned
from a closure, and the proxy sends them as 500 rather than 404.

Map upstream failures to fixed statuses, never the upstream one (LP004): a 401 from the homeserver
means the client's own access token was rejected.

| Upstream | Return from `Download` |
|---|---|
| 404 or 410, or media that's deleted or expired and can't be refreshed | `mautrix.MNotFound.WithMessage(...)` |
| 401 or 403 | `mautrix.MForbidden.WithMessage(...)` |
| 429 | `mautrix.MLimitExceeded.WithMessage(...).WithCanRetry(true)` |
| 5xx or any other status | `mautrix.MUnknown.WithMessage(...).WithStatus(http.StatusBadGateway).WithCanRetry(true)` |
| a wait that timed out, like a phone that didn't answer | `mautrix.MUnknown.WithMessage(...).WithStatus(http.StatusGatewayTimeout).WithCanRetry(true)` |
| a transport error from an HTTP client | the error, as is or wrapped with `%w` |

A media fetch is safe to retry, so the statuses clients retry automatically are the right ones here
and LP002 doesn't apply inside `Download`, or to a package-level variable only direct media code uses.
In a helper outside it, `WithCanRetry(true)` marks the retry as deliberate for LP002, and sets
`com.beeper.can_retry` for clients.

| Rule | Severity | Flags |
|---|---|---|
| DM001 | error | `Download` returns a network error unmapped: as is, or wrapped in `fmt.Errorf`, directly, through same-package helpers or through other packages of the module. Errors from an HTTP client aren't reported, and neither are errors already found not to be the library's type: after an `errors.As`/`errors.AsType` check, a type assertion or a type switch whose matching branch can't fall through (it returns, panics, or ends in an `if`/`switch` whose every branch does), or in the branch where the check failed. Also a RespError the proxy doesn't recognise: a pointer to a `mautrix.RespError`, or a `bridgev2.RespError` on mautrix before v0.32.0. |
| DM002 | warning | `Download` returns a plain error that formats an upstream status (`fmt.Errorf("unexpected status %d", resp.StatusCode)`), which is sent as 404 whatever the status was. The status is a `Status`, `StatusCode` or `Code` field of an HTTP response or of a network library's type, recognised by name as for LP004. |

### Error plumbing (EP)

| Rule | Severity | Flags |
|---|---|---|
| EP001 | error | Errors matched by exact string: `err.Error() == "..."`, `switch err.Error()` with a constant case, `strings.EqualFold(err.Error(), "...")`. Only comparisons with a non-empty constant string are flagged: comparing two errors' text (log de-duplication) and substring matches aren't, since some servers only give text. |
| EP002 | warning | In library packages (ones that don't import bridgev2, other than `main`), an `http.Response` status formatted into a plain error, so callers can't tell 429 from 403 from 5xx. Forks like fhttp count when their `Response` has net/http's fields. |
| EP004 | warning | In a function with no results, `if json.Unmarshal(...) != nil { return }`, the same with `err := ...; err != nil`, or a `json.Decoder.Decode`/`proto.Unmarshal` check, where the branch is only a bare `return`. A payload of an unexpected shape then disappears with no log. `continue` isn't flagged, since loops often skip entries of other shapes on purpose. |

### General reliability (GR)

| Rule | Severity | Flags |
|---|---|---|
| GR001 | warning | An `*http.Response` whose body is never closed and isn't passed on. |
| GR002 | warning | `http.Get`/`Post`/`Head`/`PostForm`, or `http.NewRequest` without a context. |
| GR003 | warning | A request built with a body whose `Do` can run again without the request being built again in between; the body is empty on retries. |
| GR004 | error | `os.Exit`, `log.Fatal*` or zerolog `Fatal()` outside `main`, `init` and `Must*` functions. Panics, including `log.Panic*` and zerolog `Panic()`, aren't flagged: they're alerted on and fixed at the source. |
| GR007 | warning | A blocking channel send in a Matrix handler: no `select` with a `default` or a receive case like `ctx.Done()`, a timer or a stop channel. |
| GR008 | warning | A cursor/seq/checkpoint field assigned where control can get to once a loop that calls `QueueRemoteEvent` has finished, before the events are handled. The field is recognised by name, a name heuristic. |
| GR009 | warning | A package-level map or slice written at runtime in a bridge package, shared by every login. Writes in `init` and in functions run by `sync.Once.Do`, `sync.OnceFunc`, `sync.OnceValue` or `sync.OnceValues` are lazy initialisation and aren't flagged. |
| GR011 | warning | `GetCapabilities` changes `RoomFeatures` fields under a condition (an `if`, `switch`, `select` or loop) but never the `ID`, so clients cache the wrong features. A change made on every call gives every result the same features, so it isn't flagged. |
| GR013 | warning | `LogoutRemote` that never disconnects or stops the client, when the pinned mautrix doesn't disconnect after `LogoutRemote` itself (v0.32.0 and earlier). The stopping call is recognised by name, a name heuristic. |
| GR014 | warning | A request carrying a login's credentials sent through a connection pool shared by every login on the process, where one login's traffic can get another's connection closed. The client of an `(*http.Client).Do` has to be shared on every path: `http.DefaultClient`, an `http.Client` literal with no `Transport` (or `http.DefaultTransport`), or a package-level client or transport, followed through locals, copies, struct fields the package sets and functions of the package. A client from a parameter, another package or a func value, or a field the package also sets to its own transport, isn't reported, and a transport built in a function (`&http.Transport{...}`, `Clone()`) is its own pool. Writes from other packages to an exported field aren't visible. The request has to get a header other than the standard ones (`User-Agent`, `Accept*`, `Content-*`, `Range`, `If-*`...), basic auth or a cookie from a string field that the package sets to something other than a constant, directly or through helpers it's handed to; a branch of a helper ruled out by a constant bool argument doesn't count. When the value is a parameter, the call that passes such a field is reported instead, in this package or an importer, and when the request is a parameter, the call that sets credentials on it before passing it is. In a library (a package of another module, except the standard library, bridgev2 and go.mau.fi/util) nothing is reported: a method that sends credentials kept in its own receiver is passed up through up to 3 callers in the library that call it on their receiver, and the bridge's first call to each of them in a package is reported. The library client has to be kept in a field of the bridge's NetworkAPI or LoginProcess that the package only sets to values it builds (a literal or what a function returns), or be built in a method of one. A library that the bridge can give its own client isn't reported: the client comes through an exported field or package-level variable, a constructor parameter or option, or the package returns an `*http.Client`, `*http.Transport` or `http.RoundTripper` from an exported function or method. |

### Matrix content (MC)

What clients need from bridged events and room features to render them correctly.

| Rule | Severity | Flags |
|---|---|---|
| MC001 | error | A `bridgev2.Avatar` built in the function with a non-constant `MXC` and no `Hash`, either as a literal or by assigning `MXC` to an avatar literal that has no hash. bridgev2 skips the update when the new hash equals the stored one and an MXC is already set, so every avatar change after the first is lost. Avatars passed in or returned by helpers aren't checked. |
| MC002 | warning | Image capabilities that accept `image/gif` (a `FileFeatureMap` literal's `m.image` entry, following `MimeTypes` to a package-level map) when nothing in the package uses `event.CapMsgGIF`. Clients only enable their GIF picker with `fi.mau.gif`. |
| MC003 | warning | Image, video or audio `MessageEventContent` built in the function, with a URL or file, that gets no `Info` on any path to the end of the function. Content handed to another function is assumed to get its info there. Clients use `info.mimetype` to pick a renderer and to name cached files. |

### Deliberately not included

These were considered and left out because they can't be checked without false positives:

- Permanent rejections recognised from error text ("not supported", "too large"): wording varies and
  doesn't say whether the author meant it to be retriable.
- Giving up after `TRANSIENT_DISCONNECT` with nothing scheduling a reconnect: whether something retries
  isn't visible without guessing from function names.
- Failures that are only logged in a background loop ("dead but green"): whether a loop is a
  connection loop or batch work, and whether something else reports the failure, isn't visible
  statically.
- Map fields that only grow, retry counters that never reset, unchecked indexing of protocol data
  (`nilaway` covers part of it) and unlocked metadata maps (run tests with `-race`).
- Missing certainty on failures returned before the network call.
- Errors in provisioning methods that are logged and not returned: these are usually best-effort steps
  after the main action has succeeded (saving the portal or setting an avatar after a group was created),
  where returning an error would make the client retry something that already happened.
- `UNKNOWN_ERROR` for an unclassified connect error: the framework already reconnects after
  `UNKNOWN_ERROR`, and libraries often classify and retry connect errors themselves (whatsmeow does with
  `InitialAutoReconnect`), which isn't visible from the bridge.
- A golangci-lint plugin. The analyzers in `rules` are plain `go/analysis` analyzers, so wiring one up
  is mostly boilerplate, but they're built for one package per process: the per-package AST parent map
  is cached for the life of the process and never evicted.

## Development

```sh
go test ./bridgelint/...
```

Tests use `analysistest` against small stub copies of the bridgev2 API under `rules/testdata/src`.
Each rule has positive cases (`// want`) next to the house pattern that should pass.
