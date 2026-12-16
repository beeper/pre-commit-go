# beeper/pre-commit-go

Beeper's pre-commit hooks for Go

| Hook | What it does |
|---|---|
| `zerolog-ban-msgf` | Ban use of `Msgf()` in zerolog |
| `zerolog-use-stringer` | Use `Stringer(x, y)` instead of `Str(x, y.String())` |
| `prevent-literal-http-methods` | Use `http.Method*` instead of literal method strings |
| `zerolog-ban-global-log` | Ban the global `github.com/rs/zerolog/log` logger |
| `ban-confusing-precedence` | Require parentheses when mixing `&&` with `\|\|`, different bitwise operators, bitwise with arithmetic, or `&` with shifts. Ignore a line with `// allow-confusing-precedence` |
| `bridgelint` | Check mautrix bridgev2 bridges for error-reporting and reliability mistakes, see [bridgelint/README.md](bridgelint/README.md) |

## gomodbranch

`gomodbranch` isn't a pre-commit hook: pointing a branch at an unmerged dependency is fine, so it's meant to run in CI on pull requests to the default branch. It reports `go.mod` dependencies pinned to a pseudo-version whose commit isn't on the dependency's default branch, or that are replaced with such a commit. Tagged versions and local path replacements are accepted.

`maunium.net/go/mautrix` and `go.mau.fi/util` are always checked. Add direct dependencies with `-module` (a path or `path.Match` pattern) and override the expected branch with `-branch module=branch`. Set `GITHUB_TOKEN` to avoid rate limits and to read private repositories.

```yaml
on:
  pull_request:
    paths:
      - "**/go.mod"

jobs:
  check:
    if: github.base_ref == github.event.repository.default_branch
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: actions/setup-go@v6
        with:
          go-version: stable
          cache: false
      - run: go run github.com/beeper/pre-commit-go/gomodbranch@latest -module 'go.mau.fi/mautrix-*' go.mod
        env:
          GITHUB_TOKEN: ${{ github.token }}
```
