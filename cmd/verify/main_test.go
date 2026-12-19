package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abovebeyond-ai/control/evidence"
	"github.com/abovebeyond-ai/control/gateway"
	"github.com/abovebeyond-ai/control/log"
	"github.com/abovebeyond-ai/control/policy"
)

const agent = "did:webvh:QmTest:example.org#agent-fix"

// chain opens a gateway whose clock reads now(), and returns it with its store.
func chain(t *testing.T, now func() time.Time) (*gateway.Gateway, *log.Store) {
	t.Helper()
	store, err := log.Open(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(strings.Repeat("11", 32))
	g, err := gateway.Open(gateway.Config{
		Issuer: "https://gateway.example/control", Agent: agent,
		Policy: policy.Policy{Grant: policy.Grant{Principal: "did:webvh:QmTest:example.org", Kinds: []string{"workflow.dispatch"}, Resources: []string{"x/y"}}},
		Store:  store, Key: ed25519.NewKeyFromSeed(seed), AgbomDigest: strings.Repeat("a", 64), Clock: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return g, store
}

var dispatch = policy.Action{Kind: "workflow.dispatch", Resource: "x/y", Params: map[string]any{"workflow": "w.yml", "ref": "main"}}

// act writes one whole action: request, effect, result.
func act(t *testing.T, g *gateway.Gateway) {
	t.Helper()
	v := g.Submit(dispatch, "did:webvh:QmTest:example.org", nil, nil)
	if !v.Allowed() {
		t.Fatalf("%s: %s", v.Verdict, v.Reason)
	}
	g.Follow("", v.ActionID, gateway.PhaseEffect, dispatch, "did:webvh:QmTest:example.org", v.Verdict, "effect performed", map[string]any{"ok": true})
	g.Follow("", v.ActionID, gateway.PhaseResult, dispatch, "did:webvh:QmTest:example.org", v.Verdict, "result returned", nil)
}

func records(t *testing.T, store *log.Store) []evidence.Token {
	t.Helper()
	recs, err := store.Records(agent)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

// The checkpoint is read first; the records written after it are the next checkpoint's,
// and the prefix at its size must still fold to it.
func TestAChainThatGrewSinceTheCheckpointHolds(t *testing.T) {
	g, store := chain(t, time.Now)
	act(t, g)
	cp, err := g.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	act(t, g)
	recs := records(t, store)
	ok, why := againstCheckpoint(cp, recs, g.PublicKey())
	if !ok || !strings.Contains(why, "matches the chain at that size; 3 record(s) written since") {
		t.Fatalf("a grown chain must hold at the checkpoint's size: %v %s", ok, why)
	}
	if ok, why := againstCheckpoint(cp, recs[:cp.TreeSize-1], g.PublicKey()); ok || !strings.Contains(why, "truncation detected") {
		t.Fatalf("a chain shorter than the checkpoint lost records: %v %s", ok, why)
	}
}

// A prefix that does not carry the checkpoint's head is a rewritten history, also when
// the chain is longer than the checkpoint (before, a longer chain was never compared).
func TestARewrittenPrefixIsBrokenEvenUnderALongerChain(t *testing.T) {
	g, store := chain(t, time.Now)
	act(t, g)
	cp, _ := g.Checkpoint()
	act(t, g)
	recs := records(t, store)
	cp.ChainHead = "sha-256:" + strings.Repeat("0", 64)
	if ok, why := againstCheckpoint(cp, recs, g.PublicKey()); ok || !strings.Contains(why, "signature does not verify") {
		t.Fatalf("an altered checkpoint must not verify: %v %s", ok, why)
	}
	good, _ := g.Checkpoint()
	moved := append([]evidence.Token{}, recs...)
	moved[good.TreeSize-1], moved[0] = moved[0], moved[good.TreeSize-1]
	if ok, why := againstCheckpoint(good, moved, g.PublicKey()); ok || !strings.Contains(why, "history rewritten") {
		t.Fatalf("a prefix that does not fold to the head is rewritten: %v %s", ok, why)
	}
}

// A request whose effect has not been written yet is in flight while it is young, and
// broken once it is older than the effect's window.
func TestAYoungRequestIsInFlightAndAnOldOneIsNot(t *testing.T) {
	at := time.Unix(1797660000, 0)
	g, store := chain(t, func() time.Time { return at })
	act(t, g)
	v := g.Submit(dispatch, "did:webvh:QmTest:example.org", nil, nil)
	recs := records(t, store)
	if !inFlight(recs, v.ActionID, at.Add(30*time.Second)) {
		t.Fatal("a request 30 seconds old may still be waiting for its effect")
	}
	if inFlight(recs, v.ActionID, at.Add(effectWindow+time.Second)) {
		t.Fatal("a request older than the effect's window never got its effect")
	}
	whole := recs[0].Claims()["control_action"].(string)
	if inFlight(recs[1:], whole, at) {
		t.Fatal("an action without its request is never in flight")
	}
}
