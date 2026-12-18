package effects

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abovebeyond-ai/control/policy"
)

func appDir(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "github-app-id"), []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(filepath.Join(dir, "github-app-key"), pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, key
}

// The App's proof towards GitHub is a JWT the App's own public key verifies, issued by
// the App id, a minute in the past against clock skew, and under ten minutes long.
func TestTheAppSignsAJwtGitHubWouldAccept(t *testing.T) {
	dir, key := appDir(t)
	app, ok, err := GitHub{SecretsDir: dir}.appOf()
	if err != nil || !ok {
		t.Fatalf("the App must load: ok=%v err=%v", ok, err)
	}
	now := time.Now()
	tok, err := app.jwt(now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("a JWT has three parts, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("the signature must verify with the App's key: %v", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	_ = json.Unmarshal(raw, &claims)
	if claims["iss"] != "4242" {
		t.Fatalf("iss must be the App id, got %v", claims["iss"])
	}
	iat, exp := int64(claims["iat"].(float64)), int64(claims["exp"].(float64))
	if iat > now.Unix()-59 || exp-iat > 600 {
		t.Fatalf("iat %d exp %d: must be issued in the past and live under ten minutes", iat, exp)
	}
}

// fakeGitHub answers the App's lookups and the effect's calls, and counts the mints.
func fakeGitHub(t *testing.T, installedOn string, mints *int32, gotAuthor *atomic.Value) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/orgs/"+installedOn+"/installation":
			if !strings.HasPrefix(auth, "Bearer ") || strings.Count(strings.TrimPrefix(auth, "Bearer "), ".") != 2 {
				t.Errorf("the installation lookup must carry the App's JWT, got %q", auth)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 77})
		case strings.HasSuffix(r.URL.Path, "/installation"):
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
		case r.URL.Path == "/app/installations/77/access_tokens":
			atomic.AddInt32(mints, 1)
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_minted", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case strings.Contains(r.URL.Path, "/git/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "base", "tree": map[string]any{"sha": "basetree"}})
		case strings.HasSuffix(r.URL.Path, "/git/blobs"), strings.HasSuffix(r.URL.Path, "/git/trees"), strings.HasSuffix(r.URL.Path, "/git/refs"):
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "x"})
		case strings.HasSuffix(r.URL.Path, "/git/commits"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_, has := body["author"]
			gotAuthor.Store(has)
			if auth != "Bearer ghs_minted" && auth != "Bearer ownerfile" {
				t.Errorf("the effect must carry the minted or the owner's token, got %q", auth)
			}
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "newcommit"})
		default:
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "unexpected " + r.URL.Path})
		}
	}))
}

func push(owner string) policy.Action {
	return policy.Action{Kind: "branch.push", Resource: owner + "/repo", Params: map[string]any{
		"branch": "elixir/x", "base_sha": "base", "message": "m",
		"files_sha256": mustDigest([]FileChange{{Path: "a.md", Content: "aGk="}}),
	}, Attached: map[string]any{"files": []map[string]any{{"path": "a.md", "content": "aGk="}}}}
}

func mustDigest(files []FileChange) string {
	d, _ := FilesDigest(files)
	return d
}

// With the App installed on the owner, the effect goes out on a minted installation
// token, the commit names no author so GitHub stamps the App, and a second effect on the
// same owner reuses the token instead of minting again.
func TestTheAppMintsOnceAndLetsGitHubStampTheCommit(t *testing.T) {
	dir, _ := appDir(t)
	var mints int32
	var author atomic.Value
	srv := fakeGitHub(t, "abovebeyond-ai", &mints, &author)
	defer srv.Close()
	appTokens.Lock()
	appTokens.m = map[string]struct {
		token   string
		expires time.Time
	}{}
	appTokens.Unlock()

	g := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client()}
	for i := 0; i < 2; i++ {
		out := g.Perform(context.Background(), push("abovebeyond-ai"))
		if !out.OK {
			t.Fatalf("push %d: %s", i, out.Error)
		}
	}
	if atomic.LoadInt32(&mints) != 1 {
		t.Fatalf("two effects on one owner must mint once, minted %d times", mints)
	}
	if author.Load() != false {
		t.Fatal("under the App the commit must name no author, so GitHub stamps the App")
	}
	if out := g.Perform(context.Background(), push("abovebeyond-ai")); out.Detail["via"] != "app" {
		t.Fatalf("the record must say the App carried the effect, got %v", out.Detail["via"])
	}
}

// The gateway asks the configured reviewer to look at what it opened, and the record says
// so; without a reviewer it asks nobody and says nothing.
func TestTheOwnerIsAskedToReview(t *testing.T) {
	dir, _ := appDir(t)
	var asked atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/orgs/abovebeyond-ai/installation":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 77})
		case r.URL.Path == "/app/installations/77/access_tokens":
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_minted", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/pulls"):
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"html_url": "https://github.com/o/r/pull/9", "number": 9})
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/pulls/9/requested_reviewers"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			asked.Store(body["reviewers"])
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 9, "requested_reviewers": []map[string]any{{"login": "ShaneDeconinck"}}})
		default:
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "unexpected " + r.URL.Path})
		}
	}))
	defer srv.Close()
	appTokens.Lock()
	appTokens.m = map[string]struct {
		token   string
		expires time.Time
	}{}
	appTokens.Unlock()

	open := policy.Action{Kind: "pull.open", Resource: "abovebeyond-ai/repo", Params: map[string]any{"branch": "elixir/x", "base": "main", "title": "t", "body": "b"}}
	out := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client(), Reviewer: "ShaneDeconinck"}.Perform(context.Background(), open)
	if !out.OK || out.Detail["review_requested"] != "ShaneDeconinck" {
		t.Fatalf("the reviewer must be asked and recorded: %+v", out)
	}
	if got, _ := asked.Load().([]any); len(got) != 1 || got[0] != "ShaneDeconinck" {
		t.Fatalf("GitHub must be asked for exactly the reviewer, got %v", asked.Load())
	}

	asked.Store([]any{})
	out = GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client()}.Perform(context.Background(), open)
	if got, _ := asked.Load().([]any); !out.OK || out.Detail["review_requested"] != nil || len(got) != 0 {
		t.Fatalf("without a reviewer nobody is asked and nothing is said: %+v", out)
	}
}

// A review request that fails is asked again, and one counts only when GitHub's answer
// lists the reviewer. Of the pull requests the gateway opened in October 2026, about one
// in twenty-five carried no review request: one try, then silence.
func TestTheReviewIsAskedAgainUntilGitHubListsTheReviewer(t *testing.T) {
	dir, _ := appDir(t)
	waits := reviewWaits
	reviewWaits = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { reviewWaits = waits }()
	var answers []func(w http.ResponseWriter)
	var tries atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/orgs/abovebeyond-ai/installation":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 77})
		case r.URL.Path == "/app/installations/77/access_tokens":
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_minted", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/pulls"):
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"html_url": "https://github.com/o/r/pull/9", "number": 9})
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/pulls/9/requested_reviewers"):
			n := int(tries.Add(1))
			answers[min(n, len(answers))-1](w)
		default:
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "unexpected " + r.URL.Path})
		}
	}))
	defer srv.Close()
	appTokens.Lock()
	appTokens.m = map[string]struct {
		token   string
		expires time.Time
	}{}
	appTokens.Unlock()
	failed := func(w http.ResponseWriter) {
		w.WriteHeader(502)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "Server Error"})
	}
	unlisted := func(w http.ResponseWriter) {
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"number": 9, "requested_reviewers": []any{}})
	}
	listed := func(w http.ResponseWriter) {
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"number": 9, "requested_reviewers": []map[string]any{{"login": "shanedeconinck"}}})
	}
	open := policy.Action{Kind: "pull.open", Resource: "abovebeyond-ai/repo", Params: map[string]any{"branch": "workbench/x", "base": "main", "title": "t", "body": "b"}}
	g := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client(), Reviewer: "ShaneDeconinck"}

	answers = []func(http.ResponseWriter){failed, unlisted, listed}
	out := g.Perform(context.Background(), open)
	if !out.OK || out.Detail["review_requested"] != "ShaneDeconinck" || out.Detail["review_attempts"] != 3 || tries.Load() != 3 {
		t.Fatalf("a failed and an unlisted answer must be asked again until GitHub lists the reviewer: %+v after %d tries", out, tries.Load())
	}

	tries.Store(0)
	answers = []func(http.ResponseWriter){failed}
	out = g.Perform(context.Background(), open)
	if !out.OK || out.Detail["review_requested"] != false || out.Detail["review_attempts"] != 3 || tries.Load() != 3 {
		t.Fatalf("after three failures the pull request stands and the record says no review was requested: %+v after %d tries", out, tries.Load())
	}
	if p, _ := out.Detail["review_problem"].(string); !strings.Contains(p, "502") {
		t.Fatalf("the record must say what GitHub answered last, got %q", p)
	}

	tries.Store(0)
	answers = []func(http.ResponseWriter){listed}
	out = g.Perform(context.Background(), open)
	if out.Detail["review_requested"] != "ShaneDeconinck" || out.Detail["review_attempts"] != nil || tries.Load() != 1 {
		t.Fatalf("a request GitHub takes the first time is asked once and says nothing more: %+v after %d tries", out, tries.Load())
	}
}

// An owner the App is not installed on still works through that owner's own token, and
// then the commit does name its author, because the token's owner would be stamped.
func TestAnOwnerWithoutTheAppFallsBackToItsToken(t *testing.T) {
	dir, _ := appDir(t)
	if err := os.WriteFile(filepath.Join(dir, "github-token-stocklistdealer-eu"), []byte("ownerfile"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mints int32
	var author atomic.Value
	srv := fakeGitHub(t, "abovebeyond-ai", &mints, &author)
	defer srv.Close()

	g := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client()}
	out := g.Perform(context.Background(), push("stocklistdealer-eu"))
	if !out.OK {
		t.Fatalf("the owner's token must carry the effect: %s", out.Error)
	}
	if author.Load() != true {
		t.Fatal("under an owner's token the commit must name elixir as author")
	}
	if out.Detail["via"] != "owner-token" {
		t.Fatalf("the record must say the owner's token carried the effect, got %v", out.Detail["via"])
	}
	if atomic.LoadInt32(&mints) != 0 {
		t.Fatal("nothing must be minted for an owner without the App")
	}

	out = g.Perform(context.Background(), push("nobody"))
	if out.OK || !strings.Contains(out.Error, "not installed on nobody") || !strings.Contains(out.Error, "github-token-nobody") {
		t.Fatalf("neither road must be named in the refusal: %q", out.Error)
	}
}

// Half an App is a misconfiguration, not a fallback: an id without a key refuses loudly
// rather than quietly using the owner tokens as if nothing had been asked.
func TestHalfAnAppIsRefusedNotIgnored(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "github-app-id"), []byte("1"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "github-token-x"), []byte("t"), 0o600)
	g := GitHub{SecretsDir: dir}
	_, _, err := g.credential(context.Background(), http.DefaultClient, "http://127.0.0.1:1", "x")
	if err == nil || !strings.Contains(err.Error(), "github-app-key") {
		t.Fatalf("an id without a key must refuse naming the key: %v", err)
	}
}

// A read token is the App's, downscoped to reading, for an owner the App is installed on;
// without an App there is nothing to mint from, and the refusal says so.
func TestAReadTokenIsMintedReadOnlyFromTheApp(t *testing.T) {
	dir, _ := appDir(t)
	var scope atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/orgs/abovebeyond-ai/installation":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 77})
		case strings.HasSuffix(r.URL.Path, "/installation"):
			w.WriteHeader(404)
		case r.URL.Path == "/app/installations/77/access_tokens":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			scope.Store(body["permissions"])
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_read", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	g := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client()}
	tok, exp, err := g.ReadToken(context.Background(), "abovebeyond-ai")
	if err != nil || tok != "ghs_read" || time.Until(exp) < 50*time.Minute {
		t.Fatalf("a read token must be minted: %q %v %v", tok, exp, err)
	}
	perms, _ := scope.Load().(map[string]any)
	for k, v := range ReadPermissions {
		if perms[k] != v {
			t.Fatalf("the token must be downscoped to %v, GitHub was asked for %v", ReadPermissions, perms)
		}
	}
	// A mail session checks the open issues before it opens one (v0.31.0).
	if perms["issues"] != "read" {
		t.Fatalf("a read token reads issues, GitHub was asked for %v", perms)
	}
	// The downscope may widen in what it sees; it may never widen in what it does. A
	// "write" here would pass the loop above and quietly hand the measuring side a hand.
	for k, v := range ReadPermissions {
		if v != "read" {
			t.Fatalf("a read token carries read rights only, %q asks for %q", k, v)
		}
	}
	if _, _, err := g.ReadToken(context.Background(), "nobody"); err == nil || !strings.Contains(err.Error(), "not installed on nobody") {
		t.Fatalf("an owner without the App must be refused by name: %v", err)
	}
	if _, _, err := (GitHub{SecretsDir: t.TempDir()}).ReadToken(context.Background(), "abovebeyond-ai"); err == nil || !strings.Contains(err.Error(), "no GitHub App") {
		t.Fatalf("without an App there is nothing to mint from: %v", err)
	}
}

// pullServer answers the App's token calls, the opening of a pull request with open, and
// the list of open pull requests for the branch with listed.
func pullServer(t *testing.T, open func(w http.ResponseWriter), listed func() []map[string]any, query *atomic.Value) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/orgs/abovebeyond-ai/installation":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 77})
		case r.URL.Path == "/app/installations/77/access_tokens":
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_minted", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/pulls"):
			open(w)
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/pulls"):
			if query != nil {
				query.Store(r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(listed())
		default:
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "unexpected " + r.URL.Path})
		}
	}))
}

func quickReadBack(t *testing.T) {
	t.Helper()
	waits := readBackWaits
	readBackWaits = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { readBackWaits = waits })
	appTokens.Lock()
	appTokens.m = map[string]struct {
		token   string
		expires time.Time
	}{}
	appTokens.Unlock()
}

// GitHub can answer a server error to a pull request it did create. The gateway then looks,
// and records the pull request it finds as opened, with the error beside it.
func TestAPullRequestGitHubCreatedDespiteAServerErrorIsRecordedAsOpened(t *testing.T) {
	dir, _ := appDir(t)
	quickReadBack(t)
	body := "Text.\n\nEvidence: abc"
	var query atomic.Value
	srv := pullServer(t, func(w http.ResponseWriter) {
		w.WriteHeader(500)
	}, func() []map[string]any {
		return []map[string]any{{"html_url": "https://github.com/o/r/pull/1176", "number": 1176, "title": "t", "body": strings.ReplaceAll(body, "\n", "\r\n")}}
	}, &query)
	defer srv.Close()

	open := policy.Action{Kind: "pull.open", Resource: "abovebeyond-ai/repo", Params: map[string]any{"branch": "workbench/x", "base": "main", "title": "t", "body": body}}
	out := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client()}.Perform(context.Background(), open)
	if !out.OK || out.Detail["number"] != float64(1176) || out.Detail["url"] != "https://github.com/o/r/pull/1176" {
		t.Fatalf("the pull request GitHub created must be recorded as opened: %+v", out)
	}
	if got, _ := out.Detail["read_back"].(string); !strings.Contains(got, "500") {
		t.Fatalf("the record must keep what GitHub answered first, got %v", out.Detail["read_back"])
	}
	if q, _ := query.Load().(string); !strings.Contains(q, "head=abovebeyond-ai%3Aworkbench%2Fx") || !strings.Contains(q, "state=open") || !strings.Contains(q, "base=main") {
		t.Fatalf("the look must ask for this branch's open pull requests into the base, got %q", q)
	}
}

// When nothing was created, the server error stays a failure and says that it looked.
func TestAServerErrorWithNoPullRequestStaysAFailure(t *testing.T) {
	dir, _ := appDir(t)
	quickReadBack(t)
	var looks atomic.Int32
	srv := pullServer(t, func(w http.ResponseWriter) {
		w.WriteHeader(502)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "Server Error"})
	}, func() []map[string]any {
		looks.Add(1)
		return []map[string]any{}
	}, nil)
	defer srv.Close()

	open := policy.Action{Kind: "pull.open", Resource: "abovebeyond-ai/repo", Params: map[string]any{"branch": "workbench/x", "base": "main", "title": "t", "body": "b"}}
	out := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client()}.Perform(context.Background(), open)
	if out.OK || !strings.Contains(out.Error, "GitHub answered 502") || !strings.Contains(out.Error, "no pull request for the branch afterwards") {
		t.Fatalf("no pull request means a failure that says it looked: %+v", out)
	}
	if n := looks.Load(); int(n) != len(readBackWaits) {
		t.Fatalf("the gateway must look %d times, looked %d", len(readBackWaits), n)
	}
}

// A pull request on the branch with another title or body is not this action's, and the
// gateway never claims it.
func TestAnotherPullRequestOnTheBranchIsNeverClaimed(t *testing.T) {
	dir, _ := appDir(t)
	quickReadBack(t)
	srv := pullServer(t, func(w http.ResponseWriter) {
		w.WriteHeader(500)
	}, func() []map[string]any {
		return []map[string]any{{"html_url": "https://github.com/o/r/pull/5", "number": 5, "title": "t", "body": "Text.\n\nEvidence: other"}}
	}, nil)
	defer srv.Close()

	open := policy.Action{Kind: "pull.open", Resource: "abovebeyond-ai/repo", Params: map[string]any{"branch": "workbench/x", "base": "main", "title": "t", "body": "Text.\n\nEvidence: abc"}}
	out := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client()}.Perform(context.Background(), open)
	if out.OK || !strings.Contains(out.Error, "none with this action's title and body") {
		t.Fatalf("another pull request must not be claimed: %+v", out)
	}
}

// An answer lost on the way (a timeout after GitHub acted) is looked after too.
func TestALostAnswerIsLookedAfter(t *testing.T) {
	dir, _ := appDir(t)
	quickReadBack(t)
	srv := pullServer(t, func(w http.ResponseWriter) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(201)
	}, func() []map[string]any {
		return []map[string]any{{"html_url": "https://github.com/o/r/pull/7", "number": 7, "title": "t", "body": "b"}}
	}, nil)
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 100 * time.Millisecond

	open := policy.Action{Kind: "pull.open", Resource: "abovebeyond-ai/repo", Params: map[string]any{"branch": "workbench/x", "base": "main", "title": "t", "body": "b"}}
	out := GitHub{SecretsDir: dir, Base: srv.URL, Client: client}.Perform(context.Background(), open)
	if !out.OK || out.Detail["number"] != float64(7) {
		t.Fatalf("a pull request behind a lost answer must be found: %+v", out)
	}
}

// A refusal is an answer: GitHub said no, so the gateway does not look.
func TestARefusalIsNotLookedAfter(t *testing.T) {
	dir, _ := appDir(t)
	quickReadBack(t)
	var looks atomic.Int32
	srv := pullServer(t, func(w http.ResponseWriter) {
		w.WriteHeader(422)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "Validation Failed"})
	}, func() []map[string]any {
		looks.Add(1)
		return nil
	}, nil)
	defer srv.Close()

	open := policy.Action{Kind: "pull.open", Resource: "abovebeyond-ai/repo", Params: map[string]any{"branch": "workbench/x", "base": "main", "title": "t", "body": "b"}}
	out := GitHub{SecretsDir: dir, Base: srv.URL, Client: srv.Client()}.Perform(context.Background(), open)
	if out.OK || out.Error != "GitHub answered 422: Validation Failed" || looks.Load() != 0 {
		t.Fatalf("a refusal stays as GitHub said it, without a look: %+v looks=%d", out, looks.Load())
	}
}
