package tls_client

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
)

func newRetryTestClient(t *testing.T, policy RetryPolicy, extra ...HttpClientOption) HttpClient {
	t.Helper()
	opts := append([]HttpClientOption{WithTimeoutSeconds(10), WithRetry(policy)}, extra...)
	client, err := NewHttpClient(NewNoopLogger(), opts...)
	if err != nil {
		t.Fatalf("NewHttpClient: %v", err)
	}
	return client
}

func TestRetryRetriesServerErrorsAndReplaysBody(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		body, _ := io.ReadAll(r.Body)
		if string(body) != "payload" {
			t.Errorf("attempt %d got body %q", n, body)
		}
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	var hooks int32
	client := newRetryTestClient(t, RetryPolicy{MaxRetries: 3, MinBackoff: time.Millisecond},
		WithPostHook(func(*PostResponseContext) error { atomic.AddInt32(&hooks, 1); return nil }))

	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("payload"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("server saw %d attempts, want 3", got)
	}
	if got := atomic.LoadInt32(&hooks); got != 1 {
		t.Fatalf("post hook ran %d times, want 1", got)
	}
}

func TestRetryGivesUpAfterMaxRetries(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	client := newRetryTestClient(t, RetryPolicy{MaxRetries: 2, MinBackoff: time.Millisecond})
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("server saw %d attempts, want 3 (1 + 2 retries)", got)
	}
}

func TestRetryDoesNotRetryClientErrorsOr501(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusNotImplemented} {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.WriteHeader(status)
		}))

		client := newRetryTestClient(t, RetryPolicy{MaxRetries: 3, MinBackoff: time.Millisecond})
		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		resp.Body.Close()
		srv.Close()

		if got := atomic.LoadInt32(&calls); got != 1 {
			t.Fatalf("status %d: server saw %d attempts, want 1", status, got)
		}
	}
}

func TestRetrySkipsNonReplayableBody(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := newRetryTestClient(t, RetryPolicy{MaxRetries: 3, MinBackoff: time.Millisecond})
	// io.NopCloser hides the concrete reader type, so GetBody stays nil.
	req, _ := http.NewRequest(http.MethodPost, srv.URL, io.NopCloser(strings.NewReader("once")))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("server saw %d attempts, want 1", got)
	}
}

func TestRetryStopsWhenContextIsCancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := newRetryTestClient(t, RetryPolicy{MaxRetries: 5, MinBackoff: time.Hour, MaxBackoff: time.Hour})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	start := time.Now()
	_, err := client.Do(req)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("Do did not return promptly after cancel")
	}
}

func TestRetryDisabledByDefault(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client, err := NewHttpClient(NewNoopLogger(), WithTimeoutSeconds(10))
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("server saw %d attempts, want 1", got)
	}
}

func TestRetryBackoff(t *testing.T) {
	min, max := 100*time.Millisecond, time.Second
	cases := []struct {
		attempt int
		resp    *http.Response
		want    time.Duration
	}{
		{0, nil, 100 * time.Millisecond},
		{1, nil, 200 * time.Millisecond},
		{3, nil, 800 * time.Millisecond},
		{10, nil, time.Second},
		{0, &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"0"}}}, 0},
		{0, &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"60"}}}, time.Second},
		{0, &http.Response{StatusCode: 500, Header: http.Header{"Retry-After": {"0"}}}, 100 * time.Millisecond},
		{0, &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"garbage"}}}, 100 * time.Millisecond},
	}
	for i, tc := range cases {
		if got := retryBackoff(tc.attempt, min, max, tc.resp); got != tc.want {
			t.Errorf("case %d: got %s, want %s", i, got, tc.want)
		}
	}
}
