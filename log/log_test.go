package log

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// The secondary log lives beside the store, so an unwritable store still gets its
// failure recorded (row 7.6.1); the halt drill of 10 September 2026 found it inside.
func TestTheFailureLogSurvivesAnUnwritableStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(s.Dir, 0o750)
	if err := s.RecordFailure(map[string]any{"error": "disk"}); err != nil {
		t.Fatalf("the failure could not be recorded beside an unwritable store: %v", err)
	}
	if s.Failures() != 1 || filepath.Dir(s.FailuresPath()) != dir {
		t.Fatalf("failures %d at %s", s.Failures(), s.FailuresPath())
	}
}

func TestSpendRejectsEmptyAndSerialisesConcurrentReplay(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	if fresh, err := s.Spend(""); err == nil || fresh {
		t.Fatalf("empty jti must fail, got fresh=%v err=%v", fresh, err)
	}
	const n = 8
	var wg sync.WaitGroup
	results := make([]bool, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = s.Spend("jti-race-1")
		}(i)
	}
	wg.Wait()
	wins := 0
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("Spend[%d] error: %v", i, errs[i])
		}
		if results[i] {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("expected exactly 1 Spend winner, got %d", wins)
	}
}
