// Package gateway is the Action Interception Gateway together with the
// attesting environment the reference keeps beside it: one intercepted step
// evaluates the premises, then the policy, extends the chain and the tree,
// signs a token, writes it durably, and only then answers. A refusal has its
// own record; a store that cannot be written yields FAIL_CLOSED and nothing.
//
// Inside this package is only what can change a verdict or hold a credential.
// Anchors, witnesses and verifiers read the signed checkpoint from outside.
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/abovebeyond-ai/control/attest"
	"github.com/abovebeyond-ai/control/canonical"
	"github.com/abovebeyond-ai/control/capability"
	"github.com/abovebeyond-ai/control/evidence"
	"github.com/abovebeyond-ai/control/log"
	"github.com/abovebeyond-ai/control/merkle"
	"github.com/abovebeyond-ai/control/policy"
	"github.com/abovebeyond-ai/control/premises"
)

// Engine names the code that judges; it is the software measurement.
var Engine = "control-1"

func engineForTest(name string) { Engine = name }

// Verdict is the gateway's answer with the evidence that answers for it.
type Verdict struct {
	Verdict  string
	Reason   string
	Token    evidence.Token // nil for FAIL_CLOSED: nothing could be written
	Step     int
	ActionID string // shared by the three records of one action: request, effect, result
}

// Phases of one intercepted action (row 7.1.2): the request judged before anything
// happens, the effect as performed, and the result as handed back. Each is its own
// signed record on the chain; all three carry the same control_action.
const (
	PhaseRequest = "request"
	PhaseEffect  = "effect"
	PhaseResult  = "result"
)

// Allowed says whether the effect may proceed.
func (v Verdict) Allowed() bool { return v.Verdict == "ALLOW" }

// Config of a gateway for one agent under one policy.
type Config struct {
	Issuer      string
	Agent       string
	Policy      policy.Policy
	Store       *log.Store
	Key         ed25519.PrivateKey
	AgbomDigest string // digest of the agent bill of materials when the hand submits none; the deployed commit is honest for deterministic hands
	Release     string // the gateway's own release and checksum, named in every record as control_gateway
	// PolicyVersion names the version of the policy log served ("v3 sha-256:…"), in every
	// record as control_policy; empty when the gateway reads no policy log.
	PolicyVersion string
	Platform      string           // SOFTWARE until an enclave attests
	Clock         func() time.Time // injectable for reproducible records
	// Attestation, when present, is the hardware's word: the platform becomes
	// INTEL_TDX and the measurement the MRTD from the quote, which must bind
	// this gateway's key. Without it the measurement is the software one, the
	// digest of the engine and the policy bundle, and nobody but the operator
	// vouches for it.
	Attestation *attest.Record
	// Revoked, when set, says whether the owner ended a capability before it expired, and
	// since when: Portal's list of words withdrawn early (cmd/gateway/revoked.go). A
	// capability holds to its signature and expiry on its own; this is what lets ending a
	// word at Portal reach an action the hand already holds a token for.
	Revoked func(jti string) (since string, revoked bool)
}

// Gateway holds the chain state of one agent. One instance is one path.
type Gateway struct {
	cfg         Config
	measurement string // hex, untagged
	alg         string // the measurement's algorithm: sha-256 for software, sha-384 for an MRTD
	mu          sync.Mutex
	head        string
	tree        *merkle.Tree
	step        int
	runs        map[string]policy.PathSummary // path summary per run; "" is the run of a hand that names none
	lives       map[string]policy.RunState    // where each run stands in its lifecycle (docs/run-lifecycle.md)
	// agboms remembers, per action, the digest of the bill of materials the hand
	// submitted with the request, so the effect and result records name the same one.
	agboms map[string]string
}

// Open rebuilds the chain from the store. A log whose last record does not
// replay refuses to open: acting on top of a rewrite is how it gets covered.
// OtherMeasurementError: the agent's chain is whole, but it was judged under another
// measurement than this gateway's. It happens when the confidential VM comes back from a stop
// and start on new firmware (28 October and 19 December 2026). The chain is over for this
// environment; retiring it and opening again starts a new one.
type OtherMeasurementError struct {
	Agent   string
	Was     string // the measurement the chain was judged under, untagged hex
	Now     string // this gateway's, untagged hex
	Records int
}

func (e *OtherMeasurementError) Error() string {
	return fmt.Sprintf("the evidence log for %s (%d records) was judged under measurement %s, this gateway measures %s; retire the chain before acting", e.Agent, e.Records, e.Was, e.Now)
}

// RetiredName is the name a chain judged under the measurement was retires under: the first
// eight hex digits, as the retirements of 28 October 2026 were named by hand.
func (e *OtherMeasurementError) RetiredName() string {
	was := e.Was
	if len(was) > 8 {
		was = was[:8]
	}
	return "mrtd-" + was
}

// intact replays a chain without judging it: every record signed by the key, numbered in
// sequence, and each chain head the link of the one before.
func intact(records []evidence.Token, pub ed25519.PublicKey) error {
	head := evidence.GenesisHead()
	for i, tok := range records {
		if !evidence.Verify(tok, pub) {
			return fmt.Errorf("record %d is not signed by this gateway's key", i)
		}
		c := tok.Claims()
		snapshot, err := canonical.Untag(str(c["canonical_snapshot_hash"]))
		if err != nil || num(c["step_index"]) != i {
			return fmt.Errorf("the log has a gap at record %d", i)
		}
		link := evidence.Link(head, snapshot, str(c["verdict"]))
		if ch, err := canonical.Untag(str(c["chain_head"])); err != nil || ch != link {
			return fmt.Errorf("the log breaks at record %d", i)
		}
		head = link
	}
	return nil
}

func Open(cfg Config) (*Gateway, error) {
	if cfg.Store == nil || cfg.Key == nil || cfg.Agent == "" {
		return nil, errors.New("gateway: store, key and agent are required")
	}
	if cfg.Platform == "" {
		cfg.Platform = "SOFTWARE"
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.AgbomDigest == "" {
		cfg.AgbomDigest, _ = canonical.Digest(map[string]any{"agbom": "control", "version": "unknown"})
	}
	// The software measurement names the code that judges and nothing else. The
	// policy is a claim of its own on every record (policy_bundle_hash), so a
	// grant that changes does not break the chain; a chain is one measured
	// environment, and a verifier holds every record to the same measurement.
	// Folding the bundle in here made Elixir's own chain, whose grant names
	// one repository per run, fail verification at its third record.
	measurement, err := canonical.Digest(map[string]any{"engine": Engine})
	if err != nil {
		return nil, err
	}
	alg := canonical.Algorithm
	if cfg.Attestation != nil {
		// A quote that binds another key is somebody else's attestation.
		quote, err := attest.Parse(mustDecodeB64(cfg.Attestation.QuoteB64))
		if err != nil || !attest.BindsKey(quote, cfg.Key.Public().(ed25519.PublicKey)) {
			return nil, errors.New("gateway: the attestation does not bind this gateway's key")
		}
		cfg.Platform = attest.PlatformTDX
		alg, measurement, err = canonical.UntagAny(cfg.Attestation.Measurement())
		if err != nil {
			return nil, err
		}
	}
	g := &Gateway{cfg: cfg, measurement: measurement, alg: alg, head: evidence.GenesisHead(), tree: merkle.New(), runs: map[string]policy.PathSummary{}, lives: map[string]policy.RunState{}}
	records, err := cfg.Store.Records(cfg.Agent)
	if err != nil {
		return nil, err
	}
	if len(records) > 0 {
		// A chain judged under another measurement is another environment's chain:
		// appending to it would hand the verifier a break at this record. When the chain is
		// whole (every record signed by this key, in sequence, each link folding to the
		// next), that is a new environment and not a tampered log, and the caller may retire
		// it and start anew (OtherMeasurementError). Anything less is a halt as before.
		att, _ := records[0]["submods"].(map[string]any)
		attestation, _ := att["attestation"].(map[string]any)
		if _, m, err := canonical.UntagAny(str(attestation["measurement"])); err == nil && m != measurement {
			if err := intact(records, cfg.Key.Public().(ed25519.PublicKey)); err != nil {
				return nil, fmt.Errorf("the evidence log for %s was judged under measurement %s, this gateway measures %s:%s, and %v; refusing to act on top of it", cfg.Agent, str(attestation["measurement"]), alg, measurement, err)
			}
			return nil, &OtherMeasurementError{Agent: cfg.Agent, Was: m, Now: measurement, Records: len(records)}
		}
	}
	for i, tok := range records {
		c := tok.Claims()
		// The link alone is not the proof. Until 22 September 2026 this replay checked
		// the measurement, the sequence and the chain link but not the signature, so a
		// log rewritten with recomputed links opened as if it held: the one thing an
		// attacker cannot forge is exactly the one thing that was not read.
		if !evidence.Verify(tok, g.cfg.Key.Public().(ed25519.PublicKey)) {
			return nil, fmt.Errorf("record %d of the evidence log for %s is not signed by this gateway's key; refusing to act on top of it", i, cfg.Agent)
		}
		if i == 0 {
			// A first record whose measurement cannot be read at all is no environment's.
			att, _ := tok["submods"].(map[string]any)
			attestation, _ := att["attestation"].(map[string]any)
			if _, _, err := canonical.UntagAny(str(attestation["measurement"])); err != nil {
				return nil, fmt.Errorf("the evidence log for %s was judged under measurement %s, this gateway measures %s:%s; rotate the log before acting", cfg.Agent, str(attestation["measurement"]), alg, measurement)
			}
		}
		snapshot, err := canonical.Untag(str(c["canonical_snapshot_hash"]))
		if err != nil || num(c["step_index"]) != i {
			return nil, fmt.Errorf("the evidence log for %s has a gap at record %d; refusing to act on top of it", cfg.Agent, i)
		}
		verdict := str(c["verdict"])
		link := evidence.Link(g.head, snapshot, verdict)
		if ch, err := canonical.Untag(str(c["chain_head"])); err != nil || ch != link {
			return nil, fmt.Errorf("the evidence log for %s breaks at record %d; refusing to act on top of it", cfg.Agent, i)
		}
		leaf, _ := evidence.Leaf(snapshot, verdict)
		g.tree.Append(leaf)
		g.head = link
		// The path summary of each run is rebuilt from the action written beside
		// the record, so a restart does not forget what a run already did.
		var done stepAction
		if found, _ := cfg.Store.Attachment(cfg.Agent, i, "action", &done); found {
			g.runs[done.Run] = g.summary(done.Run).Fold(done.Action, verdict)
			g.foldRun(done.Run, done.Action, verdict, int64(num(tok["iat"])), g.lifeOf(c))
		}
	}
	g.step = len(records)
	// An action with a request record and no effect record is an action the gateway was
	// stopped in the middle of (12 September 2026, 08:26 UTC: a pull.open judged ALLOW,
	// then the machine was reset before the effect was recorded). The effect may or may
	// not have reached the far end; what is certain is that nothing recorded it. The two
	// missing records are written now, saying exactly that, so every action on the chain
	// has its three and a verifier reads an interruption instead of a gap.
	g.closeInterrupted(records)
	return g, nil
}

// tailHolds reads the last record in the store and holds it to what this gateway believes:
// the same step, the same chain head, and a signature by this gateway's key. It is the
// per-action half of the fail-closed rule; Open is the once-per-start half that replays
// everything. A store that cannot be read is a halt as well, because a gateway that cannot
// see its own evidence cannot promise that the next record follows the last one.
//
// Called with g.mu held.
func (g *Gateway) tailHolds() (string, bool) {
	tail, count, err := g.cfg.Store.Tail(g.cfg.Agent)
	if err != nil {
		return "the evidence log cannot be read: " + err.Error(), false
	}
	if count != g.step {
		return fmt.Sprintf("the evidence log holds %d records where this gateway stands at step %d; refusing to act until it is replayed", count, g.step), false
	}
	if g.step == 0 {
		return "", true
	}
	if !evidence.Verify(tail, g.cfg.Key.Public().(ed25519.PublicKey)) {
		return "the last record in the evidence log is not signed by this gateway's key; refusing to act on top of it", false
	}
	head, err := canonical.Untag(str(tail.Claims()["chain_head"]))
	if err != nil || head != g.head {
		return "the last record in the evidence log does not carry the chain head this gateway holds; refusing to act on top of it", false
	}
	return "", true
}

// Interrupted is the outcome written for an action whose effect the gateway never recorded.
const Interrupted = "interrupted: the gateway stopped between the request record and the effect record; whether the effect reached the far end is not recorded"

func (g *Gateway) closeInterrupted(records []evidence.Token) {
	seen := map[string]map[string]bool{}
	var order []string
	principals := map[string]string{}
	steps := map[string]int{}
	for i, tok := range records {
		c := tok.Claims()
		id, phase := str(c["control_action"]), str(c["control_phase"])
		if id == "" {
			continue
		}
		if seen[id] == nil {
			seen[id] = map[string]bool{}
			order = append(order, id)
			principals[id] = str(c["initiating_user"])
			steps[id] = i
		}
		seen[id][phase] = true
	}
	for _, id := range order {
		if seen[id][PhaseEffect] && seen[id][PhaseResult] {
			continue
		}
		c := records[steps[id]].Claims()
		verdict := str(c["verdict"])
		outcome := map[string]any{"ok": false, "error": Interrupted}
		var done stepAction
		if found, _ := g.cfg.Store.Attachment(g.cfg.Agent, steps[id], "action", &done); !found {
			// The action beside the record went with the same reset (a file whose name
			// never reached the disk). The record's own claims still say what was judged:
			// the kind, from what the grant matched, and the resource. That is what the
			// closing records name, and they say the parameters are lost.
			kind, _, _ := strings.Cut(str(c["control_matched"]), " on ")
			done = stepAction{Action: policy.Action{Kind: kind, Resource: str(c["target_resource"])}}
			outcome["error"] = Interrupted + "; the action's parameters beside the request record were lost with the same stop, kind and resource are taken from the record"
		}
		if !seen[id][PhaseEffect] {
			g.Follow(done.Run, id, PhaseEffect, done.Action, principals[id], verdict, "effect interrupted", outcome)
		}
		if !seen[id][PhaseResult] {
			g.Follow(done.Run, id, PhaseResult, done.Action, principals[id], verdict, "result interrupted", map[string]any{"verdict": verdict, "action": id, "effect": outcome})
		}
	}
}

// stepAction is what is written beside each record so the run's path can be
// folded again at open: the run and the action, which the claims do not carry.
type stepAction struct {
	Run    string        `json:"run"`
	Action policy.Action `json:"action"`
}

// lifeOf is the lifecycle a record was judged under, from the task its claims name.
func (g *Gateway) lifeOf(c map[string]any) *policy.Lifecycle {
	task, _ := c["control_task"].(map[string]any)
	pol, _ := g.cfg.Policy.ForTask(str(task["playbook"]))
	return pol.Grant.Lifecycle
}

// foldRun moves a run's lifecycle state past one request, and marks the run it continues as
// taken: a handover is read once.
func (g *Gateway) foldRun(run string, action policy.Action, verdict string, at int64, life *policy.Lifecycle) {
	rs := g.lives[run].Fold(action, verdict, at)
	if rs.Life == nil {
		rs.Life = life
	}
	if verdict == "ALLOW" && action.Kind == policy.RunOpenKind && rs.Continues != "" {
		prev := g.lives[rs.Continues]
		prev.ContinuedBy = run
		g.lives[rs.Continues] = prev
		rs.Depth = prev.Depth + 1
	}
	g.lives[run] = rs
}

// chainSummary is the path of a run together with the runs it continues: work handed over is
// work done, so a follow-on that opens the pull request its predecessor pushed for closes as
// done. Only the definition of done reads it; the grant's counts stay per run.
func (g *Gateway) chainSummary(run string, phi policy.PathSummary) policy.PathSummary {
	out := policy.PathSummary{Steps: phi.Steps, PerKind: map[string]int{}, Resources: phi.Resources}
	for k, v := range phi.PerKind {
		out.PerKind[k] = v
	}
	seen := map[string]bool{run: true}
	for prev := g.lives[run].Continues; prev != "" && !seen[prev]; prev = g.lives[prev].Continues {
		seen[prev] = true
		for k, v := range g.runs[prev].PerKind {
			out.PerKind[k] += v
		}
	}
	return out
}

// Handover is what the run hands to the one that continues it: its handover or last checkpoint,
// with where it stood. Empty when the run has nothing to hand over.
func (g *Gateway) Handover(run string) map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	rs, ok := g.lives[run]
	if !ok || rs.Handover == nil {
		return nil
	}
	out := map[string]any{"run": run, "resource": rs.Resource, "state": rs.Claims(), "handover": rs.Handover}
	if rs.Closed == "" {
		out["stalled"] = true
	}
	return out
}

// RunView is one run as /v1/runs lists it: where it stands, and whether a follow-on may take it.
type RunView struct {
	Run      string         `json:"run"`
	Resource string         `json:"resource"`
	State    map[string]any `json:"state"`
	Stalled  bool           `json:"stalled"`
	Waiting  bool           `json:"waiting"`
}

// Runs lists the runs judged under a lifecycle, by name. A run that is waiting is one a
// follow-on may open with continues; the handover itself is read through that run.open, on
// the record.
func (g *Gateway) Runs() []RunView {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.cfg.Clock().Unix()
	out := []RunView{}
	for name, rs := range g.lives {
		if rs.Life == nil || name == "" {
			continue
		}
		out = append(out, RunView{Run: name, Resource: rs.Resource, State: rs.Claims(), Stalled: rs.Life.Stalled(rs, now), Waiting: rs.Life.Waiting(rs, now)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Run < out[j].Run })
	return out
}

func (g *Gateway) summary(run string) policy.PathSummary {
	if phi, ok := g.runs[run]; ok {
		return phi
	}
	return policy.PathSummary{PerKind: map[string]int{}}
}

// Measurement names what judges, as untagged hex: under hardware attestation
// the MRTD of the trust domain, otherwise the digest of the engine and the
// policy bundle.
func (g *Gateway) Measurement() string { return g.measurement }

// Platform is what vouches for the measurement.
func (g *Gateway) Platform() string { return g.cfg.Platform }

// Attestation is the hardware's record, or nil when software attests.
func (g *Gateway) Attestation() *attest.Record { return g.cfg.Attestation }

// PublicKey of the evidence signer.
func (g *Gateway) PublicKey() ed25519.PublicKey { return g.cfg.Key.Public().(ed25519.PublicKey) }

// Step is the next step index.
func (g *Gateway) Step() int { g.mu.Lock(); defer g.mu.Unlock(); return g.step }

// Submit is one intercepted step of a hand that names no run: every step it
// ever takes counts as one run, the strictest reading of the grant.
func (g *Gateway) Submit(action policy.Action, principal string, extension map[string]any, prem *premises.Material) Verdict {
	return g.SubmitIn("", action, principal, extension, prem)
}

// SubmitSigned is SubmitIn for a hand that signs what it sends: body is exactly
// the bytes the hand signed, signature the Ed25519 signature over them. When the
// grant names a submitter key the signature must verify under it, or the request
// is refused and the refusal recorded; when it names none, the signature is noted
// if present. The record carries control_submitter: verified, unsigned or invalid.
func (g *Gateway) SubmitSigned(run string, action policy.Action, principal string, extension map[string]any, prem *premises.Material, body, signature []byte) Verdict {
	return g.SubmitWith(run, action, principal, extension, prem, body, signature, "")
}

// SubmitWith is SubmitSigned with the principal's capability for the task (rows
// 4.2.1, 5.1.3). When the grant names a principal key, the token must verify
// under it, be meant for this gateway and this agent, be in date, and cover the
// kind and the resource; otherwise the request is refused and the refusal
// recorded. The record carries the token's digest and the task it names.
func (g *Gateway) SubmitWith(run string, action policy.Action, principal string, extension map[string]any, prem *premises.Material, body, signature []byte, token string) Verdict {
	state := "unsigned"
	if len(signature) > 0 {
		state = "invalid"
		if key := g.cfg.Policy.Grant.SubmitterKey; key != "" {
			if pub, err := hex.DecodeString(key); err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), body, signature) {
				state = "verified"
			}
		}
	}
	merged := map[string]any{"control_submitter": state}
	for k, v := range extension {
		merged[k] = v
	}
	var capReason, spendID, spendAct string
	pol := g.cfg.Policy
	if key := g.cfg.Policy.Grant.PrincipalKey; key != "" || len(g.cfg.Policy.Grant.PrincipalKeys) > 0 {
		switch {
		case token == "":
			capReason = "no capability from the principal for this task"
		default:
			// Which of the principal's keys: the one the token names as its issuer, when the
			// grant lists it by fragment (the operator's token keys), else the principal key.
			byToken := false
			if unverified, _, _, perr := capability.Parse(token); perr == nil {
				if k, named := g.cfg.Policy.Grant.PrincipalKeys[unverified.Issuer]; named {
					key, byToken = k, true
				}
			}
			if key == "" {
				capReason = "the capability's issuer is not a key the grant names"
				break
			}
			pub, err := hex.DecodeString(key)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				capReason = "the grant's principal key is not a valid key"
				break
			}
			p, err := capability.Verify(token, ed25519.PublicKey(pub), g.cfg.Issuer, g.cfg.Agent, g.cfg.Clock())
			if err != nil {
				capReason = err.Error()
				break
			}
			merged["control_capability"] = capability.Digest(token)
			task := map[string]any{"playbook": p.Task.Playbook, "project": p.Task.Project, "jti": p.ID, "exp": p.Expires, "iss": p.Issuer}
			merged["control_task"] = task
			// Portal's word is held to the set the owner signed on the token, when the grant says so.
			if g.cfg.Policy.Grant.WorkingSet && !byToken {
				did, _, _ := strings.Cut(g.cfg.Agent, "#")
				ws, err := capability.InsideWorkingSet(p, g.cfg.Policy.Grant.PrincipalKeys, did, g.cfg.Policy.Kinds(), g.cfg.Clock())
				if err != nil {
					capReason = err.Error()
					break
				}
				task["working_set"] = map[string]any{"jti": ws.ID, "iss": ws.Issuer}
			}
			if g.cfg.Revoked != nil {
				if p.ID == "" {
					capReason = "the capability has no jti"
					break
				}
				if since, ended := g.cfg.Revoked(p.ID); ended {
					capReason = "the owner ended this capability at " + since + ", before it expired"
					break
				}
			}
			// A run kind reaches no far end and the capability's kinds name effects, so its kind
			// need not be listed; its resource must, and it is held to the lifecycle of the task
			// the capability selects (docs/run-lifecycle.md).
			runKind := policy.IsRunKind(action.Kind) && policy.ResourceCovered(p.Resources, action.Resource)
			if !p.Covers(action.Kind, action.Resource) && !runKind {
				capReason = "the capability does not cover " + action.Kind + " on " + action.Resource
				break
			}
			// The task the principal named selects the task's own rules out of the grant.
			pol, capReason = g.cfg.Policy.ForTask(p.Task.Playbook)
			if capReason != "" {
				break
			}
			// A kind the grant lists under PerAction needs a word for this act, spent inside submit under g.mu.
			if containsString(pol.Grant.PerAction, action.Kind) {
				if p.ID == "" {
					capReason = "the capability has no jti"
					break
				}
				if p.Act == "" {
					capReason = action.Kind + " needs the operator's word for this act, and this word names a period instead"
					break
				}
				if want := capability.ActDigest(action); p.Act != want {
					capReason = "the operator's word names another act than this one"
					break
				}
				spendID = p.ID
				spendAct = p.Act
			}
		}
	} else if token != "" {
		merged["control_capability"] = capability.Digest(token)
	} else if g.cfg.Policy.PerTask() {
		_, capReason = g.cfg.Policy.ForTask("")
	}
	return g.submit(run, action, principal, merged, prem, pol, g.cfg.Policy.Grant.SubmitterKey != "" && state != "verified", capReason, spendID, spendAct)
}

// SubmitIn is one intercepted step within a run. The path summary the policy
// judges against is the run's: a second dispatch in the same run is refused,
// the first dispatch of the next run is not. The run's name is written as the
// claim control_run so a reader can tell the runs apart. The instance state
// moves only after the durable write, so a store failure leaves the chain
// exactly as it was.
func (g *Gateway) SubmitIn(run string, action policy.Action, principal string, extension map[string]any, prem *premises.Material) Verdict {
	capReason := ""
	if g.cfg.Policy.Grant.PrincipalKey != "" || len(g.cfg.Policy.Grant.PrincipalKeys) > 0 {
		capReason = "no capability from the principal for this task"
	} else if g.cfg.Policy.PerTask() {
		_, capReason = g.cfg.Policy.ForTask("")
	}
	return g.submit(run, action, principal, extension, prem, g.cfg.Policy, g.cfg.Policy.Grant.SubmitterKey != "", capReason, "", "")
}

// submit judges under pol: the agent's policy, or the one task of it the capability
// selected. The bundle a record names stays the agent's; the task is in control_task.
func (g *Gateway) submit(run string, action policy.Action, principal string, extension map[string]any, prem *premises.Material, pol policy.Policy, unsigned bool, capReason, spendID, spendAct string) Verdict {
	g.mu.Lock()
	defer g.mu.Unlock()
	phi := g.summary(run)
	idRaw := make([]byte, 16)
	_, _ = rand.Read(idRaw)
	actionID := hex.EncodeToString(idRaw)
	merged := map[string]any{"control_action": actionID, "control_phase": PhaseRequest}
	if run != "" {
		merged["control_run"] = run
	}
	for k, v := range extension {
		merged[k] = v
	}
	extension = merged

	if prem != nil {
		premises.Check(prem)
		claims, err := premises.Claims(prem)
		if err != nil {
			return Verdict{Verdict: "FAIL_CLOSED", Reason: "premises cannot be digested: " + err.Error()}
		}
		merged := map[string]any{}
		for k, v := range claims {
			merged[k] = v
		}
		for k, v := range extension {
			merged[k] = v
		}
		extension = merged
	}

	// The halt, mechanically (row 8.3.3 of the standard). Open replays the whole chain and
	// refuses to start on a break, but while running the gateway trusted its own memory: a
	// log rewritten under a live gateway was only caught by the next restart or by the
	// daily replay, and in between every action went through. So before each judgement the
	// tail of the store has to still be the head we hold, and that reads one record and
	// not the whole log.
	if reason, ok := g.tailHolds(); !ok {
		return Verdict{Verdict: "FAIL_CLOSED", Reason: reason}
	}

	snapshot := map[string]any{"agent_id": g.cfg.Agent, "action": action.ToMap(), "path_summary": phi.Digest(), "step_index": g.step}
	snapshotDigest, err := canonical.Digest(snapshot)
	if err != nil {
		return Verdict{Verdict: "FAIL_CLOSED", Reason: "the snapshot cannot be canonicalised: " + err.Error()}
	}

	var verdict, reason string
	switch {
	case unsigned:
		verdict, reason = "DENY", "the submission is not signed by the agent's key"
	case capReason != "":
		verdict, reason = "DENY", capReason
	case pol.RequiresPremises(action.Kind) && prem == nil:
		verdict, reason = "DENY", "no certificate of premises for "+action.Kind
	case prem != nil && !prem.Verified:
		verdict, reason = "DENY", "the certificate of premises does not verify: "+first(prem.Errors)
	case prem != nil && !acceptedJudgement(pol, prem):
		c, _ := pol.Accepted(prem.RequiredControls)
		if c == "" {
			verdict, reason = "DENY", "the certificate of premises argues no judgement"
		} else {
			verdict, reason = "DENY", "the certificate argues "+c+", which this grant does not accept"
		}
	default:
		verdict, reason = pol.Evaluate(action, phi)
	}
	// The lifecycle (docs/run-lifecycle.md) has the last word on what the grant allows: a
	// closed run, a run past its time or its requests, or one that owes a checkpoint is refused
	// whatever it asks. The state it judged is on the record, so the verdict can be repeated.
	now := g.cfg.Clock().Unix()
	if life := pol.Grant.Lifecycle; life != nil {
		rs := g.lives[run]
		var prev *policy.RunState
		if name, _ := action.Params["continues"].(string); action.Kind == policy.RunOpenKind && name != "" {
			if p, ok := g.lives[name]; ok {
				prev = &p
			}
		}
		if verdict == "ALLOW" {
			if v, r := life.Judge(run, action, g.chainSummary(run, phi), rs, now, prev); v != "" {
				verdict, reason = v, r
			}
		}
		extension["control_lifecycle"] = rs.Claims()
	}
	// Spend a per-action capability only once every check has allowed the action, under g.mu.
	if verdict == "ALLOW" && spendID != "" {
		fresh, err := g.cfg.Store.Spend(spendID)
		if err != nil {
			verdict, reason = "DENY", "the word could not be spent: "+err.Error()
		} else if !fresh {
			verdict, reason = "DENY", "this word was already spent"
		} else {
			extension["control_word"] = map[string]any{"act": spendAct, "spent": true}
		}
	}

	link := evidence.Link(g.head, snapshotDigest, verdict)
	leaf, _ := evidence.Leaf(snapshotDigest, verdict)
	treeAfter := cloneTree(g.tree)
	treeAfter.Append(leaf)

	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	params := action.Params
	if params == nil {
		params = map[string]any{}
	}
	paramsDigest, _ := canonical.Digest(params)
	if verdict == "ALLOW" {
		extension["control_matched"] = policy.Matched(action, phi, pol.Grant)
	}
	extension["control_params"] = canonical.Tag(paramsDigest)
	// The bill of materials in force: the one the hand submitted for this request (its
	// digest arrives in the extension, the document is kept beside the record by the
	// service), else the gateway's default for a hand that submits none.
	agbom := canonical.Tag(g.cfg.AgbomDigest)
	if v, ok := extension["agbom_digest"].(string); ok && v != "" {
		agbom = v
		delete(extension, "agbom_digest")
	}
	if g.agboms == nil {
		g.agboms = map[string]string{}
	}
	g.agboms[actionID] = agbom
	if g.cfg.PolicyVersion != "" {
		extension["control_policy"] = g.cfg.PolicyVersion
	}
	if g.cfg.Release != "" {
		extension["control_gateway"] = g.cfg.Release
	}
	claims := map[string]any{
		"agent_id": g.cfg.Agent, "initiating_user": principal,
		"agbom_digest": agbom, "interception_point": evidence.InterceptionPoint,
		"step_index": g.step, "chain_head": canonical.Tag(link),
		"merkle_root": canonical.Tag(hex.EncodeToString(treeAfter.Root())), "tree_size": treeAfter.Size(),
		"policy_bundle_hash": canonical.Tag(g.cfg.Policy.BundleHash()), "target_resource": action.Resource,
		"canonical_snapshot_hash": canonical.Tag(snapshotDigest), "path_summary_hash": canonical.Tag(phi.Digest()),
		"verdict": verdict, "reason": reason, "alg": "EdDSA",
	}
	for k, v := range extension {
		if _, taken := claims[k]; !taken {
			claims[k] = v
		}
	}
	token := evidence.Token{
		"iss": g.cfg.Issuer, "iat": now, "nonce": "n-" + hex.EncodeToString(nonce),
		"eat_profile": evidence.Profile, "poc_claims": claims,
		"submods": map[string]any{"attestation": map[string]any{"platform": g.cfg.Platform, "measurement": g.alg + ":" + g.measurement}},
	}
	if err := evidence.Sign(token, g.cfg.Key); err != nil {
		return Verdict{Verdict: "FAIL_CLOSED", Reason: "the token cannot be signed: " + err.Error()}
	}

	if err := g.cfg.Store.Append(g.cfg.Agent, token); err != nil { // written before release
		if ferr := g.cfg.Store.RecordFailure(map[string]any{"agent": g.cfg.Agent, "nonce": token["nonce"], "action": action.ToMap(), "error": err.Error()}); ferr != nil {
			return Verdict{Verdict: "FAIL_CLOSED", Reason: err.Error() + "; " + ferr.Error()}
		}
		return Verdict{Verdict: "FAIL_CLOSED", Reason: err.Error()}
	}

	step := g.step
	g.head = link
	g.tree = treeAfter
	g.runs[run] = phi.Fold(action, verdict)
	g.foldRun(run, action, verdict, now, pol.Grant.Lifecycle)
	g.step++

	if err := g.cfg.Store.Attach(g.cfg.Agent, step, "action", stepAction{Run: run, Action: action}); err != nil {
		_ = g.cfg.Store.RecordFailure(map[string]any{"agent": g.cfg.Agent, "step": step, "error": "action not attached: " + err.Error()})
	}
	// The authority the action was judged under, beside the record (row 4.1.1): the
	// bundle whose hash the claims carry, readable without the configuration.
	if err := g.cfg.Store.Attach(g.cfg.Agent, step, "grant", g.cfg.Policy.Bundle()); err != nil {
		_ = g.cfg.Store.RecordFailure(map[string]any{"agent": g.cfg.Agent, "step": step, "error": "grant not attached: " + err.Error()})
	}
	if prem != nil {
		if err := g.cfg.Store.Attach(g.cfg.Agent, step, "premises", prem); err != nil {
			_ = g.cfg.Store.RecordFailure(map[string]any{"agent": g.cfg.Agent, "step": step, "error": "premises not attached: " + err.Error()})
		}
	}
	return Verdict{Verdict: verdict, Reason: reason, Token: token, Step: step, ActionID: actionID}
}

// Follow writes the effect or result record of an action already judged: the same
// action id, the phase, and a digest of what happened, signed and chained like the
// request. The verdict repeats the binding decision; the reason says what the phase
// did. It folds nothing into the run's path: the request already counted.
func (g *Gateway) Follow(run, actionID, phase string, action policy.Action, principal, verdict, reason string, outcome any) Verdict {
	g.mu.Lock()
	defer g.mu.Unlock()
	if phase != PhaseEffect && phase != PhaseResult {
		return Verdict{Verdict: "FAIL_CLOSED", Reason: "unknown phase " + phase}
	}
	phi := g.summary(run)
	outcomeDigest, err := canonical.Digest(outcome)
	if err != nil {
		return Verdict{Verdict: "FAIL_CLOSED", Reason: "the outcome cannot be canonicalised: " + err.Error()}
	}
	snapshot := map[string]any{"agent_id": g.cfg.Agent, "action": action.ToMap(), "phase": phase, "outcome": canonical.Tag(outcomeDigest), "step_index": g.step}
	snapshotDigest, err := canonical.Digest(snapshot)
	if err != nil {
		return Verdict{Verdict: "FAIL_CLOSED", Reason: "the snapshot cannot be canonicalised: " + err.Error()}
	}
	link := evidence.Link(g.head, snapshotDigest, verdict)
	leaf, _ := evidence.Leaf(snapshotDigest, verdict)
	treeAfter := cloneTree(g.tree)
	treeAfter.Append(leaf)
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	agbom := canonical.Tag(g.cfg.AgbomDigest)
	if v, ok := g.agboms[actionID]; ok {
		agbom = v
	}
	claims := map[string]any{
		"agent_id": g.cfg.Agent, "initiating_user": principal,
		"agbom_digest": agbom, "interception_point": "POST_CALL_TOOL_RESULT",
		"step_index": g.step, "chain_head": canonical.Tag(link),
		"merkle_root": canonical.Tag(hex.EncodeToString(treeAfter.Root())), "tree_size": treeAfter.Size(),
		"policy_bundle_hash": canonical.Tag(g.cfg.Policy.BundleHash()), "target_resource": action.Resource,
		"canonical_snapshot_hash": canonical.Tag(snapshotDigest), "path_summary_hash": canonical.Tag(phi.Digest()),
		"verdict": verdict, "reason": reason, "alg": "EdDSA",
		"control_action": actionID, "control_phase": phase, "control_outcome": canonical.Tag(outcomeDigest),
	}
	if run != "" {
		claims["control_run"] = run
	}
	if g.cfg.PolicyVersion != "" {
		claims["control_policy"] = g.cfg.PolicyVersion
	}
	if g.cfg.Release != "" {
		claims["control_gateway"] = g.cfg.Release
	}
	token := evidence.Token{
		"iss": g.cfg.Issuer, "iat": g.cfg.Clock().Unix(), "nonce": "n-" + hex.EncodeToString(nonce),
		"eat_profile": evidence.Profile, "poc_claims": claims,
		"submods": map[string]any{"attestation": map[string]any{"platform": g.cfg.Platform, "measurement": g.alg + ":" + g.measurement}},
	}
	if err := evidence.Sign(token, g.cfg.Key); err != nil {
		return Verdict{Verdict: "FAIL_CLOSED", Reason: "the token cannot be signed: " + err.Error()}
	}
	if err := g.cfg.Store.Append(g.cfg.Agent, token); err != nil {
		_ = g.cfg.Store.RecordFailure(map[string]any{"agent": g.cfg.Agent, "nonce": token["nonce"], "action": actionID, "phase": phase, "error": err.Error()})
		return Verdict{Verdict: "FAIL_CLOSED", Reason: err.Error()}
	}
	step := g.step
	g.head = link
	g.tree = treeAfter
	g.step++
	if err := g.cfg.Store.Attach(g.cfg.Agent, step, "outcome", outcome); err != nil {
		_ = g.cfg.Store.RecordFailure(map[string]any{"agent": g.cfg.Agent, "step": step, "error": "outcome not attached: " + err.Error()})
	}
	return Verdict{Verdict: verdict, Reason: reason, Token: token, Step: step, ActionID: actionID}
}

// Checkpoint is the signed tree head an anchorer or a witness picks up.
type Checkpoint struct {
	Agent     string `json:"agent"`
	TreeSize  int    `json:"tree_size"`
	Root      string `json:"root"`
	ChainHead string `json:"chain_head"`
	// Attestation is the digest of the hardware quote the gateway runs under, when it
	// does: anchoring the checkpoint then anchors the attestation with it (row 8.1.7), so
	// the vendor-rooted report is committed to two independent clocks as well.
	Attestation string `json:"attestation,omitempty"`
	Signature   string `json:"signature"`
}

// CheckpointInput is what the checkpoint's signature covers: everything but the
// signature, the attestation digest only when there is one, so checkpoints from
// before it still verify.
func CheckpointInput(cp Checkpoint) ([]byte, error) {
	m := map[string]any{"agent": cp.Agent, "tree_size": cp.TreeSize, "root": cp.Root, "chain_head": cp.ChainHead}
	if cp.Attestation != "" {
		m["attestation"] = cp.Attestation
	}
	return canonical.Encode(m)
}

// Checkpoint of the current tree, signed by the evidence key.
func (g *Gateway) Checkpoint() (Checkpoint, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cp := Checkpoint{Agent: g.cfg.Agent, TreeSize: g.tree.Size(), Root: canonical.Tag(hex.EncodeToString(g.tree.Root())), ChainHead: canonical.Tag(g.head)}
	if g.cfg.Attestation != nil {
		cp.Attestation = canonical.Tag(canonical.SHA256(mustDecodeB64(g.cfg.Attestation.QuoteB64)))
	}
	in, err := CheckpointInput(cp)
	if err != nil {
		return cp, err
	}
	cp.Signature = hex.EncodeToString(ed25519.Sign(g.cfg.Key, in))
	return cp, nil
}

// VerifyCheckpoint checks a checkpoint's signature under a public key.
func VerifyCheckpoint(cp Checkpoint, pub ed25519.PublicKey) bool {
	in, err := CheckpointInput(cp)
	if err != nil {
		return false
	}
	sig, err := hex.DecodeString(cp.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, in, sig)
}

// InclusionProof for one step against the current tree, hex hashes.
func (g *Gateway) InclusionProof(step int) (proof []string, treeSize int, root string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	raw, err := g.tree.InclusionProof(step, g.tree.Size())
	if err != nil {
		return nil, 0, "", err
	}
	for _, p := range raw {
		proof = append(proof, hex.EncodeToString(p))
	}
	return proof, g.tree.Size(), canonical.Tag(hex.EncodeToString(g.tree.Root())), nil
}

func cloneTree(t *merkle.Tree) *merkle.Tree {
	// The tree is rebuilt from its leaves; small logs make this cheap and
	// obviously correct. A tiled log replaces it when size demands.
	c := merkle.New()
	for i := 0; i < t.Size(); i++ {
		c.AppendLeafHash(t.LeafHash(i))
	}
	return c
}

func str(v any) string { s, _ := v.(string); return s }

func num(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case interface{ Int64() (int64, error) }:
		n, _ := x.Int64()
		return int(n)
	}
	return -1
}

func first(list []string) string {
	if len(list) == 0 {
		return "unknown"
	}
	return list[0]
}

func mustDecodeB64(s string) []byte {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return raw
}

// acceptedJudgement: the working argues only judgements the grant accepts, and at least one.
func acceptedJudgement(p policy.Policy, prem *premises.Material) bool {
	_, ok := p.Accepted(prem.RequiredControls)
	return ok
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
