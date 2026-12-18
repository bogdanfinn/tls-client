package tls_client_cffi_src

import (
	"testing"
	"time"
)

func TestAsyncQueueDeliversEveryResultOnce(t *testing.T) {
	q := NewAsyncQueue[int](4096)

	const n = 500
	want := make(map[uint64]int, n)
	for i := 0; i < n; i++ {
		i := i
		ticket := q.Submit(func() int { return i })
		if ticket == 0 {
			t.Fatal("ticket 0 is reserved for 'nothing completed'")
		}
		want[ticket] = i
	}

	seen := make(map[uint64]bool, n)
	for len(seen) < n {
		ticket, result, ok := q.WaitNext(time.Second)
		if !ok {
			t.Fatalf("timed out after %d of %d results", len(seen), n)
		}
		if seen[ticket] {
			t.Fatalf("ticket %d delivered twice", ticket)
		}
		seen[ticket] = true
		if result != want[ticket] {
			t.Fatalf("ticket %d: got result %d, want %d", ticket, result, want[ticket])
		}
	}
}

func TestAsyncQueueNonBlockingPoll(t *testing.T) {
	q := NewAsyncQueue[int](1)
	start := time.Now()
	if _, _, ok := q.WaitNext(0); ok {
		t.Fatal("empty queue returned a result")
	}
	if d := time.Since(start); d > 10*time.Millisecond {
		t.Fatalf("WaitNext(0) blocked for %s", d)
	}
}

func TestAsyncQueueTimeout(t *testing.T) {
	q := NewAsyncQueue[int](1)
	start := time.Now()
	if _, _, ok := q.WaitNext(50 * time.Millisecond); ok {
		t.Fatal("empty queue returned a result")
	}
	d := time.Since(start)
	if d < 50*time.Millisecond || d > time.Second {
		t.Fatalf("WaitNext(50ms) returned after %s", d)
	}
}

func TestAsyncQueueNegativeTimeoutBlocks(t *testing.T) {
	q := NewAsyncQueue[int](1)
	start := time.Now()
	q.Submit(func() int { time.Sleep(100 * time.Millisecond); return 7 })

	_, result, ok := q.WaitNext(-1)
	if !ok || result != 7 {
		t.Fatalf("got (%d, %v), want (7, true)", result, ok)
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Fatalf("returned after %s, before the work finished", d)
	}
}

func TestAsyncQueueSubmitDoesNotBlockWhenFull(t *testing.T) {
	q := NewAsyncQueue[int](1)
	start := time.Now()
	for i := 0; i < 10; i++ {
		q.Submit(func() int { return 1 })
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("Submit blocked for %s with a full buffer", d)
	}
	for i := 0; i < 10; i++ {
		if _, _, ok := q.WaitNext(time.Second); !ok {
			t.Fatalf("only %d of 10 results drained", i)
		}
	}
}
