package effects

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/abovebeyond-ai/control/policy"
)

// Portal performs what a hand writes to Portal: an update on a project, hours, a cost, a
// project field, the state of a task, a request to measure or to run a playbook. Until
// 13 September 2026 these went straight from a session's machine to Portal's ingest API
// on the owner's token, so Portal could not tell the operator's hand from a session's and
// nothing recorded which was which. Here the token lives in the gateway's secrets
// (portal-token), the hand proposes, and every write on Portal is a record like a push.
//
// The resource of every kind is "portal:<slug>", the project as Portal names it; the
// prefix keeps a project apart from an owner/repo in the same grant.
type Portal struct {
	SecretsDir string
	Client     *http.Client
	Base       string // https://portal.abovebeyond.ai
}

// PortalResourcePrefix is what a Portal resource starts with.
const PortalResourcePrefix = "portal:"

func (p Portal) Kinds() []string { return policy.Builtin.Of("portal") }

// projectFields are the fields a project patch may carry, flat in the parameters as the
// schema names them (policy.Builtin): the same list lib/portal.mjs on the operator's
// machine refuses everything outside of. clearNextAction stands for the null Portal takes
// to empty the next action, since a schema cannot type a null.
var projectFields = []string{"status", "nextAction", "milestones", "summary", "stack", "links", "replaceLinks", "elixir", "productionTheirs"}

func (p Portal) token() (string, error) {
	raw, err := os.ReadFile(filepath.Join(p.SecretsDir, "portal-token"))
	if err != nil {
		return "", fmt.Errorf("no Portal token in the gateway's secrets")
	}
	return strings.TrimSpace(string(raw)), nil
}

// PortalSlug reads the project out of a Portal resource.
func PortalSlug(resource string) (string, bool) {
	slug, ok := strings.CutPrefix(resource, PortalResourcePrefix)
	if !ok || !portalSegment(slug) {
		return "", false
	}
	return slug, true
}

// portalSegment reports whether s can stand as one segment of a Portal ingest path. The
// gateway builds the path by joining strings, so a segment that is "." or "..", or that holds
// a separator, a query, or a percent escape (%2e%2e, %2f), would let a grant for one project
// reach another route once the web server cleans the path.
func portalSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\ ?#%")
}

func (p Portal) Perform(ctx context.Context, a policy.Action) Outcome {
	slug, ok := PortalSlug(a.Resource)
	if !ok {
		return Outcome{Error: "resource is not portal:<slug>"}
	}
	token, err := p.token()
	if err != nil {
		return Outcome{Error: err.Error()}
	}
	base := p.Base
	if base == "" {
		base = "https://portal.abovebeyond.ai"
	}
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	str := func(k string) string { s, _ := a.Params[k].(string); return s }
	call := func(method, path string, body map[string]any) (int, map[string]any, error) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+"/api/ingest/"+path, &buf)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		// The evidence travels with the effect (row 8.3.5), as a dispatch carries it in
		// its inputs and a pull request in its footer: Portal can keep the record and
		// the capability beside what was written, and refuse what nobody judged.
		if ev := str("evidence"); ev != "" {
			req.Header.Set("Control-Evidence", ev)
		}
		if capTok := str("capability"); capTok != "" {
			req.Header.Set("Control-Capability", capTok)
		}
		res, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return res.StatusCode, out, nil
	}
	// Portal's refusal in Portal's words: "refused" on a 409, "message" on a validation
	// error, and on a task that is not there the keys that are (the first task write
	// through the gateway on 2026-09-13 came back as "Portal answered 404: <nil>").
	answered := func(status int, body map[string]any) string {
		var msg any
		switch {
		case body["refused"] != nil:
			msg = body["refused"]
		case body["message"] != nil:
			msg = body["message"]
		case body["keys"] != nil:
			msg = fmt.Sprintf("no such task; open: %v", body["keys"])
		default:
			msg = "no reason given"
		}
		return fmt.Sprintf("Portal answered %d: %v", status, msg)
	}
	// Only the parameters a kind names go to Portal: the evidence fields the gateway
	// added ride in the headers, and a stray field never becomes a write.
	pick := func(keys ...string) map[string]any {
		out := map[string]any{"project": slug}
		for _, k := range keys {
			if v, ok := a.Params[k]; ok && v != nil {
				out[k] = v
			}
		}
		return out
	}
	switch a.Kind {
	case "portal.update":
		if str("title") == "" {
			return Outcome{Error: "portal.update needs params.title"}
		}
		status, body, err := call("POST", "update", pick("title", "date", "clientVisible", "body"))
		if err != nil {
			return Outcome{Error: err.Error()}
		}
		if status/100 != 2 {
			return Outcome{Error: answered(status, body)}
		}
		return Outcome{OK: true, Detail: map[string]any{"project": slug, "title": str("title"), "clientVisible": a.Params["clientVisible"] == true}}
	case "portal.time_entry":
		if _, ok := a.Params["hours"].(float64); !ok {
			return Outcome{Error: "portal.time_entry needs params.hours"}
		}
		status, body, err := call("POST", "time-entry", pick("date", "hours", "note", "billable"))
		if err != nil {
			return Outcome{Error: err.Error()}
		}
		if status/100 != 2 {
			return Outcome{Error: answered(status, body)}
		}
		return Outcome{OK: true, Detail: map[string]any{"project": slug, "hours": a.Params["hours"]}}
	case "portal.expense":
		if _, ok := a.Params["amount"].(float64); !ok || str("vendor") == "" {
			return Outcome{Error: "portal.expense needs params.vendor and params.amount"}
		}
		// The invoice, when there is one, travels attached and digest bound to
		// params.files_sha256 the way a push binds its files (since v0.18.0; until then a
		// cost went in without its document and the session uploaded the file itself, the
		// last write outside the gateway). Checked before the expense is written.
		var invoice *FileChange
		if want := str("files_sha256"); want != "" {
			files, err := DecodeFiles(a.Attached["files"])
			if err != nil || len(files) != 1 {
				return Outcome{Error: "portal.expense with files_sha256 needs exactly one file attached, the invoice: " + fmt.Sprint(err)}
			}
			if got, _ := FilesDigest(files); got != want {
				return Outcome{Error: "the attached invoice does not match params.files_sha256"}
			}
			invoice = &files[0]
		}
		status, body, err := call("POST", "expense", pick("vendor", "amount", "currency", "date", "description", "invoiceNumber", "rebillable"))
		if err != nil {
			return Outcome{Error: err.Error()}
		}
		if status/100 != 2 {
			return Outcome{Error: answered(status, body)}
		}
		detail := map[string]any{"project": slug, "vendor": str("vendor"), "amount": a.Params["amount"], "expense": body["id"]}
		if invoice != nil {
			fileID, err := p.upload(ctx, client, base, token, slug, body["id"], *invoice, str("evidence"), str("capability"))
			if err != nil {
				// The cost is in, its document is not: said so, and the record carries it.
				return Outcome{Error: fmt.Sprintf("the expense was written (id %v) but its invoice was not: %v", body["id"], err), Detail: detail}
			}
			detail["file"] = fileID
		}
		return Outcome{OK: true, Detail: detail}
	case "portal.share":
		// A document behind a link and a passphrase (portal#399). The document is the one
		// attached file, digest bound to params.files_sha256 like an invoice; the passphrase
		// arrives as its hash. Portal answers the share's id; the link is not put in the
		// outcome, since the record is public and the link is for the reader alone.
		if str("title") == "" || str("files_sha256") == "" {
			return Outcome{Error: "portal.share needs params.title and params.files_sha256"}
		}
		files, err := DecodeFiles(a.Attached["files"])
		if err != nil || len(files) != 1 {
			return Outcome{Error: "portal.share needs exactly one file attached, the document: " + fmt.Sprint(err)}
		}
		if got, _ := FilesDigest(files); got != str("files_sha256") {
			return Outcome{Error: "the attached document does not match params.files_sha256"}
		}
		fields := map[string]string{"project": slug, "title": str("title")}
		if h := str("passphrase_hash"); h != "" {
			fields["passphrase_hash"] = h
		}
		if d, ok := a.Params["days"].(float64); ok {
			fields["days"] = fmt.Sprintf("%d", int(d))
		}
		status, body, err := p.postFile(ctx, client, base, token, "share", fields, files[0], str("evidence"), str("capability"))
		if err != nil {
			return Outcome{Error: err.Error()}
		}
		if status/100 != 2 {
			return Outcome{Error: answered(status, body)}
		}
		return Outcome{OK: true, Detail: map[string]any{"project": slug, "share": body["id"], "title": str("title")}}
	case "portal.project.patch":
		fields := map[string]any{}
		for _, k := range projectFields {
			if v, ok := a.Params[k]; ok && v != nil {
				fields[k] = v
			}
		}
		if clear, _ := a.Params["clearNextAction"].(bool); clear {
			fields["nextAction"] = nil
		}
		if len(fields) == 0 {
			return Outcome{Error: "portal.project.patch needs at least one project field"}
		}
		status, body, err := call("PATCH", "project/"+slug, fields)
		if err != nil {
			return Outcome{Error: err.Error()}
		}
		if status/100 != 2 {
			return Outcome{Error: answered(status, body)}
		}
		names := make([]string, 0, len(fields))
		for k := range fields {
			names = append(names, k)
		}
		return Outcome{OK: true, Detail: map[string]any{"project": slug, "fields": names}}
	case "portal.task":
		key, state := str("key"), str("state")
		if state == "" || !portalSegment(key) {
			return Outcome{Error: "portal.task needs params.key and params.state"}
		}
		payload := map[string]any{"state": state}
		for _, k := range []string{"note", "url"} {
			if v := str(k); v != "" {
				payload[k] = v
			}
		}
		status, body, err := call("POST", "tasks/"+slug+"/"+key, payload)
		if err != nil {
			return Outcome{Error: err.Error()}
		}
		if status/100 != 2 {
			return Outcome{Error: answered(status, body)}
		}
		return Outcome{OK: true, Detail: map[string]any{"project": slug, "key": key, "state": state}}
	case "portal.measure":
		payload := map[string]any{}
		if only := str("only"); only != "" {
			payload["only"] = only
		}
		status, body, err := call("POST", "measure/"+slug, payload)
		if err != nil {
			return Outcome{Error: err.Error()}
		}
		if status/100 != 2 {
			return Outcome{Error: answered(status, body)}
		}
		return Outcome{OK: true, Detail: map[string]any{"project": slug, "queued": body["queued"], "only": str("only")}}
	case "portal.playbook":
		playbook := str("playbook")
		if !portalSegment(playbook) {
			return Outcome{Error: "portal.playbook needs params.playbook"}
		}
		status, body, err := call("POST", "playbooks/"+playbook+"/"+slug, map[string]any{})
		if err != nil {
			return Outcome{Error: err.Error()}
		}
		if status/100 != 2 {
			return Outcome{Error: answered(status, body)}
		}
		return Outcome{OK: true, Detail: map[string]any{"project": slug, "playbook": playbook, "queued": body["queued"]}}
	}
	return Outcome{Error: "no adapter for " + a.Kind}
}

// upload puts the invoice on the expense: Portal's file door takes a multipart form (the
// file, the project, the expense id, a label), and answers with the file's id.
// postFile is one multipart write to a Portal door: the fields and one file, with the
// evidence and the capability as headers like every other write (portal.share, v0.36.0).
func (p Portal) postFile(ctx context.Context, client *http.Client, base, token, door string, fields map[string]string, f FileChange, evidence, capTok string) (int, map[string]any, error) {
	content, err := base64.StdEncoding.DecodeString(f.Content)
	if err != nil {
		return 0, nil, fmt.Errorf("the attached file is not base64")
	}
	var buf bytes.Buffer
	form := multipart.NewWriter(&buf)
	part, err := form.CreateFormFile("file", path.Base(f.Path))
	if err != nil {
		return 0, nil, err
	}
	if _, err := part.Write(content); err != nil {
		return 0, nil, err
	}
	for k, v := range fields {
		_ = form.WriteField(k, v)
	}
	if err := form.Close(); err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/api/ingest/"+door, &buf)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", form.FormDataContentType())
	if evidence != "" {
		req.Header.Set("Control-Evidence", evidence)
	}
	if capTok != "" {
		req.Header.Set("Control-Capability", capTok)
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return res.StatusCode, out, nil
}

func (p Portal) upload(ctx context.Context, client *http.Client, base, token, slug string, expenseID any, f FileChange, evidence, capTok string) (any, error) {
	content, err := base64.StdEncoding.DecodeString(f.Content)
	if err != nil {
		return nil, fmt.Errorf("the invoice is not base64")
	}
	var buf bytes.Buffer
	form := multipart.NewWriter(&buf)
	name := path.Base(f.Path)
	part, err := form.CreateFormFile("file", name)
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(content); err != nil {
		return nil, err
	}
	_ = form.WriteField("project", slug)
	_ = form.WriteField("label", "Kostenbewijs")
	if n, ok := expenseID.(float64); ok {
		_ = form.WriteField("expenseId", fmt.Sprintf("%d", int(n)))
	}
	if err := form.Close(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/api/ingest/file", &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", form.FormDataContentType())
	if evidence != "" {
		req.Header.Set("Control-Evidence", evidence)
	}
	if capTok != "" {
		req.Header.Set("Control-Capability", capTok)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("Portal answered %d for the file: %v", res.StatusCode, out["message"])
	}
	return out["id"], nil
}
