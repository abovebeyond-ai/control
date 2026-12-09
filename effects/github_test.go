package effects

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// A repository owner is not case-sensitive on GitHub, and the secrets on the VM are
// fetched under lower-case names; a grant that spells the owner as the repository does
// must still find the token.
func TestTheTokenIsFoundWhateverCaseTheOwnerIsSpelledIn(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "github-token-shanedeconinck"), []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := GitHub{SecretsDir: dir}
	for _, owner := range []string{"shanedeconinck", "ShaneDeconinck", "SHANEDECONINCK"} {
		tok, err := g.token(owner)
		if err != nil || tok != "tok" {
			t.Fatalf("owner %q: token %q, err %v", owner, tok, err)
		}
	}
	if _, err := g.token("nobody"); err == nil {
		t.Fatal("an owner without a token must be refused")
	}
}

// A deletion is a tree entry with a null sha and no blob; its digest names it, so a
// hand cannot pass a deletion off as a write of nothing.
func TestADeletionCarriesNoContentAndDigestsAsADeletion(t *testing.T) {
	if _, err := DecodeFiles([]map[string]any{{"path": "a.md", "content": "aGk=", "delete": true}}); err == nil {
		t.Fatal("a deletion with content must be refused")
	}
	files, err := DecodeFiles([]map[string]any{{"path": "a.md", "delete": true}})
	if err != nil || len(files) != 1 || !files[0].Delete {
		t.Fatalf("a deletion without content must decode: %v %+v", err, files)
	}
	del, _ := FilesDigest([]FileChange{{Path: "a.md", Delete: true}})
	empty, _ := FilesDigest([]FileChange{{Path: "a.md"}})
	if del == empty {
		t.Fatal("deleting a.md and writing an empty a.md must not digest alike")
	}
}

// Every kind the adapter answers is a kind it claims: a case in the switch that the registry
// never routes to is dead, and on 19 September 2026 issue.open was exactly that for one release
// (the gateway said "no effect adapter for this kind" on an action its grant allowed).
func TestEveryHandledKindIsClaimed(t *testing.T) {
	claimed := map[string]bool{}
	for _, k := range (GitHub{}).Kinds() {
		claimed[k] = true
	}

	source, err := os.ReadFile("github.go")
	if err != nil {
		t.Fatalf("read github.go: %v", err)
	}

	for _, m := range regexp.MustCompile(`(?m)^\tcase "([a-z.]+)":`).FindAllStringSubmatch(string(source), -1) {
		if !claimed[m[1]] {
			t.Errorf("the adapter answers %q but does not name it in Kinds()", m[1])
		}
	}
}

func TestGitHubPathSegmentsRejectTraversalAndFragments(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a/b", "repo/merges#", "w?x=1", "a%2fb", "a\\b"} {
		if validGHSegment(bad) {
			t.Errorf("validGHSegment(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"abovebeyond-ai", "portal.cli", "security_1.yml", "abc123"} {
		if !validGHSegment(good) {
			t.Errorf("validGHSegment(%q) = false, want true", good)
		}
	}
	for _, badRef := range []string{"elixir/../main", "elixir/../../repos", "elixir/a#b", "elixir/", "/elixir/a", "elixir/a?b=1"} {
		if validGHRef(badRef) {
			t.Errorf("validGHRef(%q) = true, want false", badRef)
		}
	}
	if !validGHRef("elixir/security-2026-12-09") {
		t.Error("validGHRef rejected a normal branch")
	}
}
