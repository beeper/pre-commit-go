package main

import (
	"testing"
)

func TestParseGoImport(t *testing.T) {
	html := []byte(`<head><meta charset="utf-8"><meta name="go-import" content="go.mau.fi/util git https://github.com/mautrix/go-util.git"></head>`)
	repo, err := parseGoImport("go.mau.fi/util", html)
	if err != nil || repo != "mautrix/go-util" {
		t.Fatalf("got %q, %v", repo, err)
	}
	repo, err = parseGoImport("go.mau.fi/util/exslices", html)
	if err != nil || repo != "mautrix/go-util" {
		t.Fatalf("subpackage: got %q, %v", repo, err)
	}
	if _, err = parseGoImport("go.mau.fi/utility", html); err == nil {
		t.Fatal("expected no match for a different module with the same prefix")
	}
}

func TestGitHubRepoFromModule(t *testing.T) {
	for mod, want := range map[string]string{
		"github.com/beeper/viber":   "beeper/viber",
		"github.com/imroc/req/v3":   "imroc/req",
		"github.com/beeper/req/v3":  "beeper/req",
		"github.com/beeper/x/y/z/w": "beeper/x",
	} {
		if got, ok := githubRepoFromModule(mod); !ok || got != want {
			t.Errorf("%s: got %q", mod, got)
		}
	}
	if _, ok := githubRepoFromModule("go.mau.fi/util"); ok {
		t.Error("go.mau.fi/util shouldn't resolve without a request")
	}
}

func TestShouldCheck(t *testing.T) {
	c := &checker{modules: []string{"go.mau.fi/mautrix-*", "github.com/beeper/*"}}
	for mod, want := range map[string]bool{
		"maunium.net/go/mautrix":      true,
		"go.mau.fi/util":              true,
		"go.mau.fi/mautrix-whatsapp":  true,
		"github.com/beeper/viber":     true,
		"go.mau.fi/whatsmeow":         false,
		"github.com/beeper/req/v3":    false,
		"maunium.net/go/mautrix/test": false,
	} {
		if got := c.shouldCheck(mod, false); got != want {
			t.Errorf("%s: got %v, want %v", mod, got, want)
		}
	}
	if !c.shouldCheck("maunium.net/go/mautrix", true) {
		t.Error("indirect mautrix-go should be checked")
	}
	if c.shouldCheck("github.com/beeper/groupme-lib", true) {
		t.Error("indirect dependencies matching -module patterns shouldn't be checked")
	}
}

func TestIsSubmodule(t *testing.T) {
	if !isSubmodule("github.com/beeper/megabridge", "github.com/beeper/megabridge/pkg") {
		t.Error("expected nested module to be a submodule")
	}
	if isSubmodule("github.com/beeper/megabridge", "github.com/beeper/megabridge-x") {
		t.Error("prefix without slash isn't a submodule")
	}
}
