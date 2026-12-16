// gomodbranch reports go.mod dependencies pinned to commits that aren't on the dependency's default branch.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

var defaultModules = []string{"maunium.net/go/mautrix", "go.mau.fi/util"}

type problem struct {
	file string
	line int
	msg  string
}

type checker struct {
	modules  []string
	branches map[string]string
	client   *http.Client
	token    string

	repoCache    map[string]string
	branchCache  map[string]string
	compareCache map[string]bool
}

func main() {
	var modules, branches stringList
	flag.Var(&modules, "module", "Module path or path.Match pattern to check among direct dependencies, can be repeated. maunium.net/go/mautrix and go.mau.fi/util are always checked, including as indirect dependencies.")
	flag.Var(&branches, "branch", "Override the expected branch for a module as module=branch, can be repeated")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags] [go.mod files...]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	c := &checker{
		modules:      modules,
		branches:     make(map[string]string),
		client:       &http.Client{Timeout: 30 * time.Second},
		token:        os.Getenv("GITHUB_TOKEN"),
		repoCache:    make(map[string]string),
		branchCache:  make(map[string]string),
		compareCache: make(map[string]bool),
	}
	for _, b := range branches {
		mod, branch, ok := strings.Cut(b, "=")
		if !ok || mod == "" || branch == "" {
			fmt.Fprintf(os.Stderr, "Invalid -branch value %q, expected module=branch\n", b)
			os.Exit(2)
		}
		c.branches[mod] = branch
	}

	files := flag.Args()
	if len(files) == 0 {
		files = []string{"go.mod"}
	}
	var problems []problem
	failed := false
	for _, file := range files {
		p, err := c.checkFile(file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to check %s: %v\n", file, err)
			failed = true
		}
		problems = append(problems, p...)
	}
	inActions := os.Getenv("GITHUB_ACTIONS") == "true"
	for _, p := range problems {
		if inActions {
			fmt.Printf("::error file=%s,line=%d,title=Dependency not on default branch::%s\n", p.file, p.line, p.msg)
		} else {
			fmt.Printf("%s:%d: %s\n", p.file, p.line, p.msg)
		}
	}
	if len(problems) > 0 || failed {
		os.Exit(1)
	}
}

func (c *checker) shouldCheck(mod string, indirect bool) bool {
	if slices.Contains(defaultModules, mod) {
		return true
	} else if indirect {
		return false
	}
	for _, pattern := range c.modules {
		if ok, _ := path.Match(pattern, mod); ok {
			return true
		}
	}
	return false
}

func (c *checker) checkFile(file string) ([]problem, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	mf, err := modfile.Parse(file, data, nil)
	if err != nil {
		return nil, err
	}
	mainModule := ""
	if mf.Module != nil {
		mainModule = mf.Module.Mod.Path
	}
	replaces := make(map[string]*modfile.Replace)
	for _, r := range mf.Replace {
		replaces[r.Old.Path] = r
	}
	var problems []problem
	add := func(line int, format string, args ...any) {
		problems = append(problems, problem{file: file, line: line, msg: fmt.Sprintf(format, args...)})
	}
	for _, req := range mf.Require {
		mod := req.Mod
		if !c.shouldCheck(mod.Path, req.Indirect) || isSubmodule(mainModule, mod.Path) {
			continue
		}
		line := req.Syntax.Start.Line
		branchKey := mod.Path
		if r, ok := replaces[mod.Path]; ok && (r.Old.Version == "" || r.Old.Version == mod.Version) {
			line = r.Syntax.Start.Line
			if modfile.IsDirectoryPath(r.New.Path) {
				continue
			}
			mod = r.New
		}
		if !module.IsPseudoVersion(mod.Version) {
			continue
		}
		rev, err := module.PseudoVersionRev(mod.Version)
		if err != nil {
			add(line, "%s has an invalid pseudo-version %s: %v", mod.Path, mod.Version, err)
			continue
		}
		repo, err := c.resolveRepo(mod.Path)
		if err != nil {
			add(line, "Couldn't find the GitHub repository of %s: %v", mod.Path, err)
			continue
		}
		branch, ok := c.branches[branchKey]
		if !ok {
			branch, ok = c.branches[mod.Path]
		}
		if !ok {
			branch, err = c.defaultBranch(repo)
			if err != nil {
				add(line, "Couldn't get the default branch of %s: %v", repo, err)
				continue
			}
		}
		onBranch, err := c.isOnBranch(repo, branch, rev)
		if err != nil {
			add(line, "Couldn't check whether %s@%s is on %s: %v", repo, rev, branch, err)
		} else if !onBranch {
			add(line, "%s is pinned to commit %s, which isn't on the %s branch of %s. Merge the dependency change first and point to a commit on %s.", mod.Path, rev, branch, repo, branch)
		}
	}
	return problems, nil
}

func isSubmodule(mainModule, mod string) bool {
	return mainModule != "" && strings.HasPrefix(mod, mainModule+"/")
}

var goImportRegex = regexp.MustCompile(`<meta\s+name=["']go-import["']\s+content=["']([^"']+)["']`)

// githubRepoFromModule returns owner/repo for github.com module paths without any network requests.
func githubRepoFromModule(mod string) (string, bool) {
	parts := strings.Split(mod, "/")
	if len(parts) >= 3 && parts[0] == "github.com" {
		return parts[1] + "/" + parts[2], true
	}
	return "", false
}

func parseGoImport(mod string, html []byte) (string, error) {
	for _, match := range goImportRegex.FindAllSubmatch(html, -1) {
		fields := strings.Fields(string(match[1]))
		if len(fields) != 3 || (mod != fields[0] && !strings.HasPrefix(mod, fields[0]+"/")) {
			continue
		}
		if fields[1] != "git" {
			return "", fmt.Errorf("unsupported VCS %s", fields[1])
		}
		repoURL := strings.TrimSuffix(fields[2], ".git")
		repo, ok := strings.CutPrefix(repoURL, "https://github.com/")
		if !ok || strings.Count(repo, "/") != 1 {
			return "", fmt.Errorf("%s isn't a GitHub repository", fields[2])
		}
		return repo, nil
	}
	return "", errors.New("no matching go-import meta tag")
}

func (c *checker) resolveRepo(mod string) (string, error) {
	if repo, ok := githubRepoFromModule(mod); ok {
		return repo, nil
	}
	if repo, ok := c.repoCache[mod]; ok {
		return repo, nil
	}
	resp, err := c.client.Get("https://" + mod + "?go-get=1")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	repo, err := parseGoImport(mod, body)
	if err != nil {
		return "", err
	}
	c.repoCache[mod] = repo
	return repo, nil
}

func (c *checker) githubGet(apiPath string, into any) error {
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/"+apiPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		hint := ""
		if resp.StatusCode == http.StatusNotFound && c.token == "" {
			hint = " (set GITHUB_TOKEN to access private repositories)"
		}
		return fmt.Errorf("HTTP %d from GitHub: %s%s", resp.StatusCode, strings.TrimSpace(string(body)), hint)
	}
	return json.NewDecoder(resp.Body).Decode(into)
}

func (c *checker) defaultBranch(repo string) (string, error) {
	if branch, ok := c.branchCache[repo]; ok {
		return branch, nil
	}
	var resp struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := c.githubGet("repos/"+repo, &resp); err != nil {
		return "", err
	}
	c.branchCache[repo] = resp.DefaultBranch
	return resp.DefaultBranch, nil
}

func (c *checker) isOnBranch(repo, branch, rev string) (bool, error) {
	key := repo + "@" + branch + "..." + rev
	if ok, cached := c.compareCache[key]; cached {
		return ok, nil
	}
	var resp struct {
		Status string `json:"status"`
	}
	if err := c.githubGet(fmt.Sprintf("repos/%s/compare/%s...%s?per_page=1", repo, branch, rev), &resp); err != nil {
		return false, err
	}
	ok := resp.Status == "identical" || resp.Status == "behind"
	c.compareCache[key] = ok
	return ok, nil
}
