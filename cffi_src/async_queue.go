package tls_client_cffi_src

import (
	"sync/atomic"
	"time"
)

// AsyncQueue runs work on goroutines and hands back each result once, in
// completion order, tagged with the ticket Submit returned. It lets a host
// language keep many requests in flight with a single thread waiting in
// WaitNext, instead of one blocked OS thread per request (issue #300).
type AsyncQueue[T any] struct {
	nextTicket  atomic.Uint64
	completions chan asyncCompletion[T]
}

type asyncCompletion[T any] struct {
	ticket uint64
	result T
}

// NewAsyncQueue returns a queue whose completion buffer holds buffer
// results. When it is full, finished work waits on its goroutine; Submit
// never blocks.
func NewAsyncQueue[T any](buffer int) *AsyncQueue[T] {
	return &AsyncQueue[T]{completions: make(chan asyncCompletion[T], buffer)}
}

// Submit starts work on a new goroutine and returns its ticket. Tickets start
// at 1, so 0 can mean "nothing completed" to callers.
func (q *AsyncQueue[T]) Submit(work func() T) uint64 {
	ticket := q.nextTicket.Add(1)
	go func() {
		q.completions <- asyncCompletion[T]{ticket: ticket, result: work()}
	}()
	return ticket
}

// WaitNext returns the next finished result. A timeout of 0 only checks, a
// negative timeout waits until a result arrives, a positive one waits at most
// that long. ok is false when nothing finished in time.
func (q *AsyncQueue[T]) WaitNext(timeout time.Duration) (ticket uint64, result T, ok bool) {
	var c asyncCompletion[T]

	switch {
	case timeout == 0:
		select {
		case c = <-q.completions:
		default:
			return 0, result, false
		}
	case timeout < 0:
		c = <-q.completions
	default:
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case c = <-q.completions:
		case <-timer.C:
			return 0, result, false
		}
	}

	return c.ticket, c.result, true
}
