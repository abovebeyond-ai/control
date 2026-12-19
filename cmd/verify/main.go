// verify replays the evidence a gateway wrote, with nothing but the store,
// the public key and the measurement: every chain, every record's premises
// against the material beside it, and the checkpoint against the head.
//
//	verify --store DIR --key HEX [--measurement HEX] [--checkpoint checkpoint.json] [--attestation attestation.json]
//	verify --gateway URL [--key HEX] [--offline]
//
// With --gateway everything is read from the running gateway over HTTP: its
// agents, records, attachments, attestation and live checkpoints, so a stranger
// verifies without the store directory. The key defaults to the one the
// gateway publishes; pass --key to hold it to a key you obtained elsewhere.
//
// Exit 0 when everything holds. Without --measurement the first record of each
// chain says which policy judged and the rest must agree with it. With
// --attestation the hardware's quote is verified under Intel's roots, it must
// bind the key given, and its MRTD becomes the measurement every record must
// carry: that is what makes the chain Tier 3 to a stranger.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/abovebeyond-ai/control/anchor"
	"github.com/abovebeyond-ai/control/attest"
	"github.com/abovebeyond-ai/control/canonical"
	"github.com/abovebeyond-ai/control/capability"
	"github.com/abovebeyond-ai/control/evidence"
	"github.com/abovebeyond-ai/control/gateway"
	"github.com/abovebeyond-ai/control/log"
	"github.com/abovebeyond-ai/control/premises"
)

func main() {
	dir := flag.String("store", "", "the evidence store directory")
	keyHex := flag.String("key", "", "the gateway's public key, hex")
	measurement := flag.String("measurement", "", "the expected measurement, hex (default: the first record's)")
	checkpoint := flag.String("checkpoint", "", "a signed checkpoint to check against the chain")
	anchors := flag.String("anchors", "", "a receipts directory written by cmd/anchor: the latest receipt per agent is checked and the chain must extend it")
	offline := flag.Bool("offline", false, "check anchor receipts and the attestation without the network")
	attestation := flag.String("attestation", "", "the gateway's attestation record (attestation.json beside the store)")
	gatewayURL := flag.String("gateway", "", "read everything from a running gateway at this URL instead of a store directory")
	endorsement := flag.String("endorsement", "", "Google's launch endorsement for the firmware (a .binarypb); default: fetched by MRTD unless --offline")
	releaseSHA384 := flag.String("release-sha384", "", "the SHA-384 of the release binary the machine should have measured into RTMR3 (from the release asset)")
	didLog := flag.String("did-log", "", "the did.jsonl (file or URL) whose #control-gateway history supplies the keys: the current one for the attestation, and for each chain the one that signed it (instead of --key)")
	flag.Parse()
	var src source
	var live *remote
	if *gatewayURL != "" {
		live = &remote{base: strings.TrimRight(*gatewayURL, "/")}
		src = live
		if *keyHex == "" {
			var k struct {
				PublicKey string `json:"public_key"`
			}
			fail(live.get("/v1/key", nil, &k))
			*keyHex = k.PublicKey
			fmt.Printf("note   the key is the one the gateway publishes, %s; hold it to a published one with --key\n", *keyHex)
		}
	}
	// The keys: one given by hand, or the history of #control-gateway from the identity
	// log. A gateway rebuilt from its image has a new key; the chains its predecessor
	// signed verify under the old one, which the log still names at the versions it held.
	var keys []ed25519.PublicKey
	var didRaw []byte
	if *didLog != "" {
		raw, err := readRef(*didLog)
		fail(err)
		didRaw = raw
		history, err := anchor.KeysOf(raw, "control-gateway")
		fail(err)
		for _, k := range history {
			keys = append(keys, ed25519.PublicKey(k))
		}
		*keyHex = hex.EncodeToString(history[len(history)-1])
		fmt.Printf("note   keys from the identity log: %d under #control-gateway, current %s…\n", len(keys), (*keyHex)[:16])
	} else {
		if *dir == "" && live == nil || *keyHex == "" {
			fmt.Fprintln(os.Stderr, "usage: verify --store DIR (--key HEX | --did-log FILE|URL) [--measurement HEX] [--checkpoint FILE] | verify --gateway URL")
			os.Exit(2)
		}
		pubRaw, err := hex.DecodeString(*keyHex)
		if err != nil || len(pubRaw) != ed25519.PublicKeySize {
			fmt.Fprintln(os.Stderr, "the key is not a 32-byte hex Ed25519 public key")
			os.Exit(2)
		}
		keys = []ed25519.PublicKey{ed25519.PublicKey(pubRaw)}
	}
	current := keys[len(keys)-1]
	if src == nil {
		store, err := log.Open(*dir)
		fail(err)
		src = localStore{store}
	}
	agents, err := src.Agents()
	fail(err)
	broken := 0
	var rec attest.Record
	haveAttestation := false
	if *attestation != "" {
		raw, err := os.ReadFile(*attestation)
		fail(err)
		fail(json.Unmarshal(raw, &rec))
		haveAttestation = true
	} else if live != nil {
		// The running gateway says what attests it; a software gateway answers 404.
		if err := live.get("/v1/attestation", nil, &rec); err == nil {
			haveAttestation = true
		} else {
			fmt.Printf("note   the gateway attests in software: the operator vouches for its measurement\n")
		}
	}
	var quoteDigest string
	if haveAttestation {
		if raw, err := base64.StdEncoding.DecodeString(rec.QuoteB64); err == nil {
			quoteDigest = canonical.Tag(canonical.SHA256(raw))
		}
		if rec.PublicKey != *keyHex {
			fmt.Printf("BROKEN attestation: it binds key %s, not %s\n", rec.PublicKey, *keyHex)
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		err = attest.Verify(ctx, &rec, attest.Options{Collateral: !*offline})
		cancel()
		if err != nil {
			fmt.Printf("BROKEN attestation: %v\n", err)
			os.Exit(1)
		}
		_, *measurement, _ = canonical.UntagAny(rec.Measurement())
		fmt.Printf("holds  attestation: %s quote binds the key, MRTD %s\n", rec.Platform, rec.MRTD)
		// The release the machine says it runs, from its newest record: the asset at that
		// tag is what RTMR3 must carry. The checker's own tag is not the reference (13
		// September 2026: the watcher moved to v0.16.3 for its checker while the machine
		// stayed on v0.16.2, and held the machine to the wrong binary).
		if *releaseSHA384 == "" && !*offline {
			tag, sha256Hex := releaseFromAttestation(&rec)
			if tag == "" {
				tag, sha256Hex = releaseOf(src, agents)
			}
			if tag != "" {
				sum384, err := releaseAsset(tag, sha256Hex)
				if err != nil {
					fmt.Printf("note   gateway: the release %s the records name could not be fetched: %v\n", tag, err)
				} else {
					*releaseSHA384 = sum384
					fmt.Printf("holds  gateway: the records name release %s, whose asset matches its published sha256\n", tag)
				}
			}
		}
		broken += bootLayers(&rec, *endorsement, *releaseSHA384, *offline)
	}
	for _, agent := range agents {
		// The live checkpoint is read before the chain, never after. Read after, every
		// record written in between looked like truncation: on 19 December 2026 the daily
		// check reported a checkpoint over 8169 records against 8166 presented, three
		// records the gateway wrote while the checker was busy with anchors and quotes.
		// Read before, the chain can only be longer, and its prefix must fold to it.
		var cp gateway.Checkpoint
		haveCheckpoint := false
		if *checkpoint != "" {
			raw, err := os.ReadFile(*checkpoint)
			fail(err)
			fail(json.Unmarshal(raw, &cp))
			haveCheckpoint = log.Safe(cp.Agent) == log.Safe(agent)
		} else if live != nil {
			fail(live.get("/v1/checkpoint", map[string]string{"agent": agent}, &cp))
			haveCheckpoint = true
		}
		records, err := src.Records(agent)
		readAt := time.Now()
		if err != nil {
			fmt.Printf("BROKEN %s: %v\n", agent, err)
			broken++
			continue
		}
		if len(records) == 0 {
			continue
		}
		m := *measurement
		if m == "" {
			att, _ := records[0]["submods"].(map[string]any)
			attestation, _ := att["attestation"].(map[string]any)
			_, m, _ = canonical.UntagAny(fmt.Sprint(attestation["measurement"]))
		}
		// The key that signed this chain: the first in the history under which record 0
		// verifies. A chain begun under a predecessor's key is that predecessor's chain.
		pub := current
		for _, k := range keys {
			if len(records) > 0 && evidence.Verify(records[0], k) {
				pub = k
				break
			}
		}
		if !pub.Equal(current) {
			fmt.Printf("note   %s: signed by an earlier gateway key, %s…\n", agent, hex.EncodeToString(pub)[:16])
		}
		r := evidence.VerifyChain(records, pub, m)
		if !r.OK {
			fmt.Printf("BROKEN %s: %s\n", agent, r.Reason)
			broken++
			continue
		}
		fmt.Printf("holds  %s: %s\n", agent, r.Reason)
		// Row 7.1.2: every request has its effect and its result, under one action id.
		phases := map[string]map[string]bool{}
		order := []string{}
		for _, tok := range records {
			c := tok.Claims()
			id, _ := c["control_action"].(string)
			ph, _ := c["control_phase"].(string)
			if id == "" {
				continue
			}
			if phases[id] == nil {
				phases[id] = map[string]bool{}
				order = append(order, id)
			}
			phases[id][ph] = true
		}
		incomplete := 0
		for _, id := range order {
			if !phases[id]["request"] || !phases[id]["effect"] || !phases[id]["result"] {
				if inFlight(records, id, readAt) {
					fmt.Printf("note   %s: action %s is still in flight: its request is under %s old\n", agent, id[:8], effectWindow)
					continue
				}
				fmt.Printf("BROKEN %s: action %s lacks one of request, effect, result\n", agent, id[:8])
				incomplete++
			}
		}
		if incomplete > 0 {
			broken += incomplete
		} else if len(order) > 0 {
			fmt.Printf("holds  %s: %d action(s), each with request, effect and result\n", agent, len(order))
		}
		for i, tok := range records {
			c := tok.Claims()
			if _, ok := c["proveml_certificate_hash"]; !ok {
				continue
			}
			var material premises.Material
			found, err := src.Attachment(agent, i, "premises", &material)
			if err != nil || !found {
				fmt.Printf("BROKEN %s record %d: no premises material beside the record\n", agent, i)
				broken++
				continue
			}
			if err := premises.Replay(c, material); err != nil {
				fmt.Printf("BROKEN %s record %d: %v\n", agent, i, err)
				broken++
			}
		}
		// The principal's word. A request record that names a capability's issuer under
		// control_task.iss was allowed on a capability that issuer signed; where the identity
		// log is given and the capability is kept beside the record, a stranger re-verifies
		// it here against the key the log publishes under that fragment, and learns at which
		// version that key became public. "Admitted by #operator-2, key valid since version
		// 13" is the sentence the standard asks for (rows 4.1.6, 4.2.2): the chain ends at a
		// person, not at the application that carried the token.
		if didRaw != nil {
			named, err := anchor.KeysNamed(didRaw, "operator")
			if err != nil {
				fmt.Printf("BROKEN identity log: %v\n", err)
				broken++
			}
			byWord := map[string]int{}
			for i, tok := range records {
				c := tok.Claims()
				task, _ := c["control_task"].(map[string]any)
				iss, _ := task["iss"].(string)
				if iss == "" || c["control_phase"] != "request" || !strings.Contains(iss, "#operator") {
					continue
				}
				var kept map[string]any
				found, err := src.Attachment(agent, i, "capability", &kept)
				capTok, _ := kept["capability"].(string)
				if err != nil || !found || capTok == "" {
					fmt.Printf("note   %s record %d: admitted by %s; the capability itself is not kept beside the record (gateway before v0.20.0)\n", agent, i, iss[strings.LastIndex(iss, "#"):])
					continue
				}
				if digest, _ := c["control_capability"].(string); digest != capability.Digest(capTok) {
					fmt.Printf("BROKEN %s record %d: the capability beside the record is not the one the record names\n", agent, i)
					broken++
					continue
				}
				var holds *anchor.KeyAt
				for k := range named {
					// The log's ids are did:web (the parallel document) or did:webvh; the fragment is the name.
					if named[k].ID[strings.LastIndex(named[k].ID, "#"):] == iss[strings.LastIndex(iss, "#"):] && capability.SignedBy(capTok, ed25519.PublicKey(named[k].Key)) {
						holds = &named[k]
						break
					}
				}
				if holds == nil {
					fmt.Printf("BROKEN %s record %d: admitted by %s, but no key the log publishes under that name signed the capability\n", agent, i, iss)
					broken++
					continue
				}
				byWord[fmt.Sprintf("%s, key valid since version %d (%s)", iss[strings.LastIndex(iss, "#"):], holds.Version, holds.Time[:10])]++
			}
			for word, n := range byWord {
				fmt.Printf("holds  %s: %d action(s) admitted by %s; the signature verifies under the published key\n", agent, n, word)
			}
		}
		// Row 1.1.1: the digest in the record resolves to a manifest. Where a bill of
		// materials is kept beside a record, its canonical digest must be the record's.
		named := map[string]int{}
		for i, tok := range records {
			c := tok.Claims()
			want, _ := c["agbom_digest"].(string)
			var manifest map[string]any
			found, err := src.Attachment(agent, i, "agbom", &manifest)
			if err != nil || !found {
				continue
			}
			got, err := canonical.Digest(manifest)
			if err != nil || canonical.Tag(got) != want {
				fmt.Printf("BROKEN %s record %d: the bill of materials beside the record is not the one the record names\n", agent, i)
				broken++
				continue
			}
			what, _ := manifest["agbom"].(string)
			if m, ok := manifest["model"].(map[string]any); ok && m != nil {
				what += " with model " + fmt.Sprint(m["id"])
			}
			named[what]++
		}
		for what, n := range named {
			fmt.Printf("holds  %s: %d record(s) name their bill of materials: %s\n", agent, n, what)
		}
		if *anchors != "" {
			r, err := anchor.Latest(*anchors, agent)
			fail(err)
			if r == nil {
				fmt.Printf("note   %s: no anchor receipt\n", agent)
			} else {
				b, err := anchor.BackendOf(r)
				fail(err)
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				err = anchor.Check(ctx, r, pub, b, !*offline)
				cancel()
				size := r.Checkpoint.TreeSize
				switch {
				case err != nil:
					fmt.Printf("BROKEN %s: anchor %s: %v\n", agent, r.Backend, err)
					broken++
				case size > len(records):
					fmt.Printf("BROKEN %s: truncation detected: the anchor covers %d records, only %d presented\n", agent, size, len(records))
					broken++
				case size == 0:
					// An empty chain was anchored (its genesis head); anything written since extends it.
					fmt.Printf("holds  %s: anchored empty on %s at %s, and the chain extends it\n", agent, r.Backend, r.AnchoredAt)
				case records[size-1].Claims()["chain_head"] != r.Checkpoint.ChainHead:
					fmt.Printf("BROKEN %s: history rewritten: the chain presented at size %d does not fold to the anchored head\n", agent, size)
					broken++
				default:
					fmt.Printf("holds  %s: anchored at size %d on %s at %s, and the chain extends it\n", agent, size, r.Backend, r.AnchoredAt)
					// Row 8.1.7: the vendor-rooted attestation, committed to the anchor too.
					switch {
					case r.Checkpoint.Attestation == "":
						fmt.Printf("note   %s: the anchored checkpoint carries no attestation digest\n", agent)
					case quoteDigest != "" && r.Checkpoint.Attestation != quoteDigest:
						// An earlier quote: the daily retake or a reboot since the anchor. It
						// holds when that quote is kept, verifies, and binds the same key to
						// the same measurement.
						earlier, found, err := src.Attestation(r.Checkpoint.Attestation)
						switch {
						case err != nil || !found:
							fmt.Printf("BROKEN %s: the anchored checkpoint commits to attestation %s, which is not kept\n", agent, r.Checkpoint.Attestation[:20])
							broken++
						case earlier.PublicKey != rec.PublicKey || earlier.MRTD != rec.MRTD:
							fmt.Printf("BROKEN %s: the anchored attestation binds another key or measurement than the one presented\n", agent)
							broken++
						default:
							ctx2, cancel2 := context.WithTimeout(context.Background(), time.Minute)
							err := attest.Verify(ctx2, &earlier, attest.Options{Collateral: !*offline})
							cancel2()
							if err != nil {
								fmt.Printf("BROKEN %s: the anchored attestation does not verify: %v\n", agent, err)
								broken++
							} else {
								fmt.Printf("holds  %s: anchored under an earlier quote of the same key and measurement, kept and verified\n", agent)
							}
						}
					case quoteDigest != "":
						fmt.Printf("holds  %s: the attestation presented is the one anchored on %s\n", agent, r.Backend)
					}
				}
			}
		}
		if haveCheckpoint {
			if ok, why := againstCheckpoint(cp, records, pub); ok {
				fmt.Printf("holds  %s: %s\n", agent, why)
			} else {
				fmt.Printf("BROKEN %s: %s\n", agent, why)
				broken++
			}
		}
	}
	if broken > 0 {
		os.Exit(1)
	}
}

// source is where the evidence comes from: the store directory, or a running
// gateway over HTTP, which serves the same things a stranger needs.
type source interface {
	Agents() ([]string, error)
	Records(agent string) ([]evidence.Token, error)
	Attachment(agent string, step int, name string, into any) (bool, error)
	Attestation(digest string) (attest.Record, bool, error)
}

// localStore reads a store directory, with the kept attestations beside it.
type localStore struct{ *log.Store }

func (l localStore) Attestation(digest string) (attest.Record, bool, error) {
	var r attest.Record
	_, hexDigest, err := canonical.UntagAny(digest)
	if err != nil {
		return r, false, err
	}
	raw, err := os.ReadFile(filepath.Join(l.Dir, "attestations", hexDigest+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	return r, true, json.Unmarshal(raw, &r)
}

type remote struct{ base string }

func (r *remote) get(path string, query map[string]string, into any) error {
	u := r.base + path
	if len(query) > 0 {
		q := url.Values{}
		for k, v := range query {
			q.Set(k, v)
		}
		u += "?" + q.Encode()
	}
	resp, err := http.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return errNotFound
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("the gateway answered %d for %s", resp.StatusCode, path)
	}
	return json.NewDecoder(resp.Body).Decode(into)
}

var errNotFound = errors.New("not found")

func (r *remote) Agents() ([]string, error) {
	var out struct {
		Agents []string `json:"agents"`
	}
	return out.Agents, r.get("/v1/agents", nil, &out)
}

func (r *remote) Records(agent string) ([]evidence.Token, error) {
	var out struct {
		Records []evidence.Token `json:"records"`
	}
	return out.Records, r.get("/v1/records", map[string]string{"agent": agent}, &out)
}

func (r *remote) Attestation(digest string) (attest.Record, bool, error) {
	var rec attest.Record
	err := r.get("/v1/attestation", map[string]string{"digest": digest}, &rec)
	if errors.Is(err, errNotFound) {
		return rec, false, nil
	}
	return rec, err == nil, err
}

func (r *remote) Attachment(agent string, step int, name string, into any) (bool, error) {
	err := r.get("/v1/attachment", map[string]string{"agent": agent, "step": strconv.Itoa(step), "name": name}, into)
	if errors.Is(err, errNotFound) {
		return false, nil
	}
	return err == nil, err
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// bootLayers holds the machine to its layers (since v0.15.0): the firmware to Google's
// signed endorsement, the boot chain to the replayed event log, and RTMR3 to the
// gateway's own inputs. Each layer is its own line, so a reader sees which of the
// three parties' words the quote rests on and where it stops.
func bootLayers(rec *attest.Record, endorsementFile, releaseSHA384 string, offline bool) int {
	broken := 0
	// The firmware.
	var raw []byte
	var err error
	switch {
	case endorsementFile != "":
		raw, err = os.ReadFile(endorsementFile)
	case offline:
		fmt.Printf("note   firmware: offline, Google's endorsement for MRTD %s not fetched (%s)\n", rec.MRTD[:16], attest.EndorsementURL(rec.MRTD))
	default:
		raw, err = attest.FetchEndorsement(nil, rec)
	}
	if err != nil {
		fmt.Printf("BROKEN firmware: %v\n", err)
		broken++
	} else if raw != nil {
		fw, err := attest.VerifyFirmware(rec, raw, time.Time{})
		if err != nil {
			fmt.Printf("BROKEN firmware: %v\n", err)
			broken++
		} else {
			fmt.Printf("holds  firmware: MRTD is one Google signed for UEFI %s… (endorsed %s, svn %d)\n", fw.UEFISHA384[:16], fw.EndorsedAt.Format("2006-01-02"), fw.SVN)
		}
	}
	// The boot chain.
	if rec.EventLog == "" {
		fmt.Printf("note   boot: the record carries no event log; RTMR0 to RTMR2 are unnamed digests\n")
	} else if boot, err := attest.ReplayBootLog(rec); err != nil {
		fmt.Printf("BROKEN boot: %v\n", err)
		broken++
	} else {
		fmt.Printf("holds  boot: %d events replay to RTMR0 to RTMR2; secure boot %v; kernel %q\n", boot.Events, boot.SecureBoot, boot.Kernel)
		for _, a := range boot.Apps {
			fmt.Printf("       boot: EFI application %s\n", a)
		}
		for _, f := range boot.Files {
			fmt.Printf("       boot: %s %s\n", f.SHA384, f.Name)
		}
	}
	// Our own layer.
	if err := attest.VerifyRTMR3(rec); err != nil {
		if len(rec.RTMR3Inputs) == 0 {
			fmt.Printf("note   gateway: %v\n", err)
		} else {
			fmt.Printf("BROKEN gateway: %v\n", err)
			broken++
		}
	} else {
		for _, in := range rec.RTMR3Inputs {
			fmt.Printf("holds  gateway: RTMR3 carries %s %s\n", in.Name, in.SHA384)
			if in.Name == "control-gateway-linux-amd64" && releaseSHA384 != "" && in.SHA384 != releaseSHA384 {
				fmt.Printf("BROKEN gateway: the measured binary is not the release asset (%s…)\n", releaseSHA384[:16])
				broken++
			}
		}
		if releaseSHA384 != "" && !broken1(rec, releaseSHA384) {
			fmt.Printf("holds  gateway: the measured binary is the release asset\n")
		}
	}
	return broken
}

func broken1(rec *attest.Record, releaseSHA384 string) bool {
	for _, in := range rec.RTMR3Inputs {
		if in.Name == "control-gateway-linux-amd64" {
			return in.SHA384 != releaseSHA384
		}
	}
	return true
}

// readRef reads a file or fetches a URL: the identity log, wherever it is.
func readRef(ref string) ([]byte, error) {
	if !strings.HasPrefix(ref, "https://") && !strings.HasPrefix(ref, "http://") {
		return os.ReadFile(ref)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", ref, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", ref, res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, 8<<20))
}

// releaseFromAttestation reads the release the quote itself names (v0.17.2 and later).
func releaseFromAttestation(rec *attest.Record) (string, string) {
	tag, rest, ok := strings.Cut(rec.Release, " ")
	if !ok || !strings.HasPrefix(rest, "sha256:") {
		return "", ""
	}
	return tag, strings.TrimPrefix(rest, "sha256:")
}

// releaseOf reads "vX.Y.Z sha256:HEX" from the newest record of any chain: what the
// gateway says it runs, written by the boot script that installed it by that checksum.
func releaseOf(src source, agents []string) (string, string) {
	// The newest record across every chain: a chain that has not grown since an older
	// release still names that older release.
	var latest float64
	tag, sum := "", ""
	for _, agent := range agents {
		records, err := src.Records(agent)
		if err != nil || len(records) == 0 {
			continue
		}
		c := records[len(records)-1].Claims()
		at, _ := c["iat"].(float64)
		v, _ := c["control_gateway"].(string)
		t, rest, ok := strings.Cut(v, " ")
		if !ok || !strings.HasPrefix(rest, "sha256:") || at < latest {
			continue
		}
		latest, tag, sum = at, t, strings.TrimPrefix(rest, "sha256:")
	}
	return tag, sum
}

// releaseAsset fetches the gateway binary of a release, holds it to the sha256 the
// records name, and returns its SHA-384, which is what the machine measured into RTMR3.
func releaseAsset(tag, sha256Hex string) (string, error) {
	url := "https://github.com/abovebeyond-ai/control/releases/download/" + tag + "/control-gateway-linux-amd64"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", fmt.Errorf("%s: %s", url, res.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<20)) // a static Go binary, tens of megabytes
	if err != nil {
		return "", err
	}
	if got := canonical.SHA256(raw); got != sha256Hex {
		return "", fmt.Errorf("the asset at %s has sha256 %s, the records name %s", tag, got[:16], sha256Hex[:16])
	}
	sum := sha512.Sum384(raw)
	return hex.EncodeToString(sum[:]), nil
}

// againstCheckpoint holds a chain to a checkpoint read before it: the chain may have grown
// since, so the checkpoint covers a prefix, and the record at its size must carry its head
// and its root. A chain shorter than the checkpoint lost records.
func againstCheckpoint(cp gateway.Checkpoint, records []evidence.Token, pub ed25519.PublicKey) (bool, string) {
	switch {
	case !gateway.VerifyCheckpoint(cp, pub):
		return false, "the checkpoint's signature does not verify"
	case cp.TreeSize > len(records):
		return false, fmt.Sprintf("truncation detected: the checkpoint covers %d records, only %d presented", cp.TreeSize, len(records))
	case cp.TreeSize == 0:
		return true, "checkpoint at size 0"
	}
	at := records[cp.TreeSize-1].Claims()
	if cp.ChainHead != at["chain_head"] || cp.Root != at["merkle_root"] {
		return false, "history rewritten: the chain presented does not fold to the checkpointed head"
	}
	if since := len(records) - cp.TreeSize; since > 0 {
		return true, fmt.Sprintf("checkpoint at size %d matches the chain at that size; %d record(s) written since", cp.TreeSize, since)
	}
	return true, fmt.Sprintf("checkpoint at size %d matches the chain", cp.TreeSize)
}

// effectWindow is how long an action may lack its effect and result when the chain is
// read: the gateway gives an effect a minute, and the margin covers the result after it.
const effectWindow = 2 * time.Minute

// inFlight says whether an incomplete action may simply not be finished yet: it has a
// request, issued less than effectWindow before the chain was read. One older than that
// never got its effect or result, and stays broken.
func inFlight(records []evidence.Token, id string, readAt time.Time) bool {
	for _, tok := range records {
		c := tok.Claims()
		if c["control_action"] != id || c["control_phase"] != "request" {
			continue
		}
		iat, ok := wholeSeconds(tok["iat"])
		return ok && readAt.Sub(time.Unix(iat, 0)) < effectWindow
	}
	return false
}

func wholeSeconds(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}
