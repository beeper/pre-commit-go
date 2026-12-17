package rules

import (
	"fmt"
	"go/ast"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"
)

func TestMSS(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), MSSAnalyzer, "mss")
}

func TestBS(t *testing.T) {
	MautrixVersion = "local"
	defer func() { MautrixVersion = "" }()
	analysistest.Run(t, analysistest.TestData(), BSAnalyzer, "bs")
}

func TestFrameworkHas(t *testing.T) {
	cases := map[string]bool{
		"":                                      false,
		"local":                                 true,
		"v0.32.0":                               false,
		"v0.32.1":                               true,
		"v0.33.0":                               true,
		"v0.32.1-0.20261017155816-789c6d4faeb3": false,
		"v0.32.1-0.20261019120000-0123456789ab": true,
		"local@2026-10-19T00:49:15+03:00":       false,
		"local@2026-10-20T09:00:00Z":            true,
		"local@unreadable":                      true,
	}
	for v, want := range cases {
		MautrixVersion = v
		if got := FrameworkHas(FeatureReloginDefault); got != want {
			t.Errorf("FrameworkHas(relogin) with %q = %v, want %v", v, got, want)
		}
	}
	lacks := map[string]bool{
		"":                           false,
		"devel":                      false,
		"local":                      false,
		"v0.31.0":                    true,
		"v0.32.0":                    false,
		"local@2026-10-12T00:00:00Z": true,
	}
	for v, want := range lacks {
		MautrixVersion = v
		if got := FrameworkLacks(FeatureMediaProxyNetworkErrors); got != want {
			t.Errorf("FrameworkLacks(media proxy) with %q = %v, want %v", v, got, want)
		}
	}
	MautrixVersion = ""
}

func TestConfigValidation(t *testing.T) {
	cases := map[string]string{
		"":                           "",
		"status_mapper: [wrapErr]\n": "field status_mapper not found",
		"disable: [GR012]\n":         "disable: unknown rule GR012",
		"severity: {XX001: info}\n":  "severity: unknown rule XX001",
		"severity: {MSS001: warn}\n": "severity: warn for MSS001 must be error, warning or info",
	}
	defer func() { ConfigOverride = "" }()
	for content, want := range cases {
		ConfigOverride = filepath.Join(t.TempDir(), ConfigFileName)
		if err := os.WriteFile(ConfigOverride, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig("")
		switch {
		case want == "" && err != nil:
			t.Errorf("config %q: unexpected error %v", content, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("config %q: error %v, want %q", content, err, want)
		}
	}
}

func TestDisconnectEventsAddToDefaults(t *testing.T) {
	defer func() { ConfigOverride = "" }()
	ConfigOverride = filepath.Join(t.TempDir(), ConfigFileName)
	if err := os.WriteFile(ConfigOverride, []byte("disconnect_events:\n  example.com/lib: [\"*Gone\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.DisconnectEvents) != len(DefaultDisconnectEvents)+1 {
		t.Errorf("disconnect events = %v, want the defaults plus example.com/lib", cfg.DisconnectEvents)
	}
	if _, ok := DefaultDisconnectEvents["example.com/lib"]; ok {
		t.Error("loading a config changed DefaultDisconnectEvents")
	}
}

// factWants passes on analysistest's errors about facts, or the rest of them. The module fixtures say
// both what the rules report and what ErrAnalyzer passes between packages, and each test checks its half.
type factWants struct {
	t     *testing.T
	facts bool
}

var factErrorRegex = regexp.MustCompile(`: (unexpected fact:|fact "|no fact was reported matching)`)

func (f factWants) Errorf(format string, args ...any) {
	f.t.Helper()
	if msg := fmt.Sprintf(format, args...); factErrorRegex.MatchString(msg) == f.facts {
		f.t.Error(msg)
	}
}

// TestCrossPackage runs in module mode, where errors are followed into other packages of the module.
func TestCrossPackage(t *testing.T) {
	dir := filepath.Join(analysistest.TestData(), "crossmod")
	analysistest.Run(factWants{t, false}, dir, MSSAnalyzer, "./connector", "./conv", "./db", "./errs", "./lib")
	analysistest.Run(t, dir, BSAnalyzer, "./state")
}

func TestErrSummaries(t *testing.T) {
	defer func() { MautrixVersion = "" }()
	MautrixVersion = "local"
	analysistest.Run(factWants{t, true}, filepath.Join(analysistest.TestData(), "crossmod"), ErrAnalyzer, "./connector", "./conv", "./db", "./errs", "./lib")
	analysistest.Run(factWants{t, true}, filepath.Join(analysistest.TestData(), "dmmod"), ErrAnalyzer, "./...")
}

func TestLP(t *testing.T) {
	analysistest.RunWithSuggestedFixes(t, analysistest.TestData(), LPAnalyzer, "lp")
}

func TestLPLogin(t *testing.T) {
	analysistest.RunWithSuggestedFixes(t, analysistest.TestData(), LPAnalyzer, "lplogin")
	analysistest.Run(t, analysistest.TestData(), LPAnalyzer, "lpfieldsurl", "lpfieldsassign", "lpstart")
	analysistest.Run(t, filepath.Join(analysistest.TestData(), "lpoldmod"), LPAnalyzer, "./...")
	analysistest.Run(t, filepath.Join(analysistest.TestData(), "lpkindmod"), LPAnalyzer, "./...")
}

func TestDM(t *testing.T) {
	defer func() { MautrixVersion = "" }()
	MautrixVersion = "local"
	analysistest.Run(t, analysistest.TestData(), DMAnalyzer, "dm")
	analysistest.Run(factWants{t, false}, filepath.Join(analysistest.TestData(), "dmmod"), DMAnalyzer, "./...")
	MautrixVersion = ""
	analysistest.Run(t, analysistest.TestData(), DMAnalyzer, "dm")
	MautrixVersion = "v0.31.0"
	analysistest.Run(t, analysistest.TestData(), DMAnalyzer, "dmold")
}

func TestEP(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), EPAnalyzer, "ep", "epnetlib", "epmain", "epdecode")
}

func TestGR(t *testing.T) {
	defer func() { MautrixVersion = "" }()
	MautrixVersion = "v0.32.0"
	analysistest.Run(t, analysistest.TestData(), GRAnalyzer, "gr")
	MautrixVersion = ""
	analysistest.Run(t, analysistest.TestData(), GRAnalyzer, "grunknown")
	analysistest.Run(t, analysistest.TestData(), GRPoolAnalyzer, "grpool", "example.com/poollib")
	analysistest.Run(t, filepath.Join(analysistest.TestData(), "poolmod"), GRPoolAnalyzer, "./...", "example.com/sharedlib/...")
}

func TestMC(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), MCAnalyzer, "mc", "mcgif", "mcrej")
}

func TestBL(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), BLAnalyzer, "bl")
}

// A reasonless ignore can't be covered by analysistest: the `// want` text on the directive's own line
// would be read as the reason.
func TestParseIgnore(t *testing.T) {
	cases := []struct {
		text   string
		rules  []string
		reason string
	}{
		{text: "// just a comment"},
		{text: "//bridgelint:ignore MSS002 the reason", rules: []string{"MSS002"}, reason: "the reason"},
		{text: "//bridgelint:ignore MSS002 BS004 two rules", rules: []string{"MSS002", "BS004"}, reason: "two rules"},
		{text: "//bridgelint:ignore all everything here", rules: []string{"all"}, reason: "everything here"},
		{text: "//bridgelint:ignore MSS002", rules: []string{"MSS002"}},
		{text: "//bridgelint:ignore because I said so", reason: "because I said so"},
		{text: "//bridgelint:ignore"},
	}
	for _, c := range cases {
		entry := parseIgnore(&ast.Comment{Text: c.text})
		if entry == nil {
			if c.rules != nil || c.reason != "" {
				t.Errorf("parseIgnore(%q) = nil, want rules %v reason %q", c.text, c.rules, c.reason)
			}
			continue
		}
		if entry.reason != c.reason {
			t.Errorf("parseIgnore(%q) reason = %q, want %q", c.text, entry.reason, c.reason)
		}
		if len(entry.rules) != len(c.rules) {
			t.Errorf("parseIgnore(%q) rules = %v, want %v", c.text, entry.rules, c.rules)
			continue
		}
		for _, want := range c.rules {
			if _, ok := entry.rules[want]; !ok {
				t.Errorf("parseIgnore(%q) rules = %v, missing %q", c.text, entry.rules, want)
			}
		}
	}
}

func TestWrapVerbArgs(t *testing.T) {
	cases := map[string][]int{
		"x: %w":          {0},
		"%d %s: %w":      {2},
		"100%% %v %w %w": {1, 2},
		"%*d %w":         {2},
		"no verbs":       nil,
		"%[2]w":          {1},
		"a %s: %[1]w":    {0},
		"%v %[1]w %w":    {0, 1},
		"%[w":            nil,
		"%[0]w":          nil, // an index must be 1-based; fmt rejects this, so nothing is wrapped
	}
	for format, want := range cases {
		got := wrapVerbArgs(format)
		if len(got) != len(want) {
			t.Errorf("wrapVerbArgs(%q) = %v, want %v", format, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("wrapVerbArgs(%q) = %v, want %v", format, got, want)
			}
		}
	}
}
