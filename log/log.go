// Package log is the durable evidence log: one append-only JSON Lines file
// per agent, a secondary log for the times the primary could not be written,
// and attachments beside a record (the premises a token's digests cover).
//
// Write-before-release is only a promise if the write is durable when Append
// returns: the line is flushed and fsynced under an exclusive lock. A log
// that cannot be written returns ErrUnavailable and the gateway fails closed.
package log

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/abovebeyond-ai/control/evidence"
)

// ErrUnavailable: the store could not be written; nothing may be released.
var ErrUnavailable = errors.New("evidence store unavailable")

var unsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Store is a directory of agent logs.
type Store struct {
	Dir       string
	Available bool // false models pipeline failure, for the fail-closed test
	spendMu   sync.Mutex
}

// Open a store at a directory, creating it.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return &Store{Dir: dir, Available: true}, nil
}

// Safe is the agent id as a file name: a did:webvh with a fragment keeps only
// what a filesystem likes. Agents() returns these; Records accepts either form.
func Safe(agent string) string { return unsafe.ReplaceAllString(agent, "_") }

func (s *Store) agentDir(agent string) string { return filepath.Join(s.Dir, Safe(agent)) }
func (s *Store) file(agent string) string     { return s.agentDir(agent) + ".jsonl" }

// Append writes one record durably.
func (s *Store) Append(agent string, token evidence.Token) error {
	if !s.Available {
		return ErrUnavailable
	}
	line, err := json.Marshal(token)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	f, err := os.OpenFile(s.file(agent), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

// Records of an agent, in the order written.
func (s *Store) Records(agent string) ([]evidence.Token, error) {
	return readRecords(s.file(agent), agent)
}

// A retired chain's name: what follows the agent's file name, such as mrtd-f21e6b48. Letters,
// digits and dashes only, so a name read from a request never leaves the store directory.
var retiredName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Retire moves an agent's chain aside: the log becomes <agent>.jsonl.<name> and its
// attachments <agent>.<name>/, nothing is deleted, and the next Append starts a new chain at
// step 0. The retired chain still verifies on its own, under the measurement it was judged
// under. A name already taken is refused rather than overwritten.
func (s *Store) Retire(agent, name string) error {
	if !retiredName.MatchString(name) {
		return fmt.Errorf("a retired chain's name is letters, digits and dashes, not %q", name)
	}
	if _, err := os.Stat(s.file(agent) + "." + name); err == nil {
		return fmt.Errorf("the evidence log for %s already has a retired chain %s", agent, name)
	}
	if _, err := os.Stat(s.agentDir(agent) + "." + name); err == nil {
		return fmt.Errorf("the attachments of %s already have a retired chain %s", agent, name)
	}
	if err := os.Rename(s.file(agent), s.file(agent)+"."+name); err != nil {
		return err
	}
	if err := os.Rename(s.agentDir(agent), s.agentDir(agent)+"."+name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if d, err := os.Open(s.Dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Retired names the chains of an agent that were moved aside, sorted.
func (s *Store) Retired(agent string) ([]string, error) {
	matches, err := filepath.Glob(s.file(agent) + ".*")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range matches {
		if name := strings.TrimPrefix(m, s.file(agent)+"."); retiredName.MatchString(name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}

// RetiredRecords are the records of a retired chain, in the order written.
func (s *Store) RetiredRecords(agent, name string) ([]evidence.Token, error) {
	if !retiredName.MatchString(name) {
		return nil, fmt.Errorf("no retired chain %q", name)
	}
	return readRecords(s.file(agent)+"."+name, agent)
}

// RetiredAttachment reads material beside a record of a retired chain; nil when there is none.
func (s *Store) RetiredAttachment(agent, name string, step int, kind string, into any) (bool, error) {
	if !retiredName.MatchString(name) {
		return false, fmt.Errorf("no retired chain %q", name)
	}
	return readAttachment(filepath.Join(s.agentDir(agent)+"."+name, kind, strconv.Itoa(step)+".json"), into)
}

func readRecords(path, agent string) ([]evidence.Token, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []evidence.Token
	for i, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		var tok evidence.Token
		if err := dec.Decode(&tok); err != nil {
			return nil, fmt.Errorf("line %d of the evidence log for %s is not a record: %v", i, agent, err)
		}
		out = append(out, tok)
	}
	return out, nil
}

// Tail is the last record and how many there are, without parsing the ones before it.
// The gateway asks this before every judgement (the fail-closed check), and parsing five
// thousand records to read the last one would put the whole log in the path of every
// action. One read, one parse.
func (s *Store) Tail(agent string) (evidence.Token, int, error) {
	raw, err := os.ReadFile(s.file(agent))
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	count, last := 0, ""
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		count++
		last = line
	}
	if count == 0 {
		return nil, 0, nil
	}
	dec := json.NewDecoder(strings.NewReader(last))
	dec.UseNumber()
	var tok evidence.Token
	if err := dec.Decode(&tok); err != nil {
		return nil, count, fmt.Errorf("the last line of the evidence log for %s is not a record: %v", agent, err)
	}
	return tok, count, nil
}

// Agents that have a log here.
func (s *Store) Agents() ([]string, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".jsonl") && e.Name() != "failures.jsonl" {
			out = append(out, strings.TrimSuffix(e.Name(), ".jsonl"))
		}
	}
	sort.Strings(out)
	return out, nil
}

// RecordAccess writes who read what and when (row 7.6.4) to access.jsonl beside
// the chains; a read that cannot be recorded is still served, and the failure log
// says the access record is missing.
func (s *Store) RecordAccess(info map[string]any) error {
	info["at"] = time.Now().UTC().Format(time.RFC3339)
	line, _ := json.Marshal(info)
	f, err := os.OpenFile(filepath.Join(s.Dir, "access.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// Spend marks a capability's id as used and says whether this is the first time. A word that
// names one act (Payload.Act) may be presented once: without spending it, an attacker on a
// machine that holds the hand key could replay the same signed word for as long as it has not
// expired, and "the operator signed this action" would mean "signed one like it, once".
// Durable on purpose: a restart that forgets is a restart that allows a replay.
func (s *Store) Spend(id string) (bool, error) {
	if id == "" {
		return false, errors.New("capability has no jti")
	}
	s.spendMu.Lock()
	defer s.spendMu.Unlock()
	path := filepath.Join(s.Dir, "spent.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return false, err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		var seen struct {
			ID string `json:"jti"`
		}
		if json.Unmarshal([]byte(line), &seen) == nil && seen.ID == id {
			return false, nil
		}
	}
	line, _ := json.Marshal(map[string]any{"jti": id, "at": time.Now().UTC().Format(time.RFC3339)})
	if _, err := f.Write(append(line, '\n')); err != nil {
		return false, err
	}
	return true, f.Sync()
}

// FailuresPath is the secondary durable log (row 7.6.1): beside the store
// directory, not in it, so an evidence store that cannot be written still gets
// its failure recorded. The halt drill of 10 September 2026 found it inside.
func (s *Store) FailuresPath() string {
	return filepath.Join(filepath.Dir(filepath.Clean(s.Dir)), filepath.Base(filepath.Clean(s.Dir))+"-failures.jsonl")
}

// Failures counts the entries of the secondary log.
func (s *Store) Failures() int {
	raw, err := os.ReadFile(s.FailuresPath())
	if err != nil {
		return 0
	}
	return len(strings.Split(strings.TrimSpace(string(raw)), "\n")) - boolToInt(strings.TrimSpace(string(raw)) == "")
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RecordFailure writes to the secondary log; if that fails too, the error says so.
func (s *Store) RecordFailure(info map[string]any) error {
	info["at"] = time.Now().UTC().Format(time.RFC3339)
	line, _ := json.Marshal(info)
	f, err := os.OpenFile(s.FailuresPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return errors.New("neither the evidence log nor the failure log could be written")
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// Attach keeps material beside a record, by step: what a token's digests
// cover, so a stranger can replay the check. After the record, never instead.
func (s *Store) Attach(agent string, step int, name string, data any) error {
	dir := filepath.Join(s.agentDir(agent), name)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(data, "", " ")
	if err != nil {
		return err
	}
	// Written whole and synced, then renamed into place. The records were synced from
	// the first day; the material beside them was not, and every hard reset of the
	// machine on 11 and 12 September 2026 left the attachments of the minute before it
	// as empty files (35 of them, all beside intact records). A reset is a power cut:
	// a file whose name reached the disk but whose bytes did not reads as empty.
	final := filepath.Join(dir, strconv.Itoa(step)+".json")
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Attachment reads material beside a record; nil when there is none.
func (s *Store) Attachment(agent string, step int, name string, into any) (bool, error) {
	return readAttachment(filepath.Join(s.agentDir(agent), name, strconv.Itoa(step)+".json"), into)
}

func readAttachment(path string, into any) (bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(raw, into)
}
