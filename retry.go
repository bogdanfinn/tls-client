package tls_client

import (
	"context"
	"io"
	"math"
	"strconv"
	"time"

	http "github.com/bogdanfinn/fhttp"
)

// RetryPolicy configures automatic retries for HttpClient.Do. See WithRetry.
type RetryPolicy struct {
	// MaxRetries is how many times a request is sent again after the first
	// attempt. Zero or less disables retries.
	MaxRetries int
	// MinBackoff is the wait before the first retry. Every later retry waits
	// twice as long as the one before, up to MaxBackoff. Zero means 500ms.
	MinBackoff time.Duration
	// MaxBackoff caps the wait between two attempts, including a wait asked
	// for by a Retry-After response header. Zero means 30s.
	MaxBackoff time.Duration
	// ShouldRetry decides whether an attempt is retried. resp is nil when err
	// is not. Nil means DefaultShouldRetry.
	ShouldRetry func(ctx context.Context, resp *http.Response, err error) bool
}

const (
	defaultRetryMinBackoff = 500 * time.Millisecond
	defaultRetryMaxBackoff = 30 * time.Second
	// how much of a discarded response body is read so the connection can be
	// reused; anything longer is not worth reading just to keep the conn.
	retryDrainLimit = 64 << 10
)

// WithRetry makes the client retry requests that fail with a transport error
// or come back with a retryable status code (429 and 5xx except 501, by
// default), waiting with exponential backoff between attempts.
//
// A request with a body is only retried when the body can be read again,
// that is when req.GetBody is set. http.NewRequest sets it for
// *bytes.Buffer, *bytes.Reader and *strings.Reader bodies. The method is not
// looked at: a POST that failed after the server handled it is sent again. Use
// ShouldRetry to exclude such requests. Pre-request hooks
// run once before the first attempt and post-response hooks once with the
// final result.
func WithRetry(policy RetryPolicy) HttpClientOption {
	return func(config *httpClientConfig) {
		p := policy
		config.retryPolicy = &p
	}
}

// DefaultShouldRetry retries transport errors, 429 Too Many Requests and 5xx
// responses other than 501 Not Implemented. It never retries once the
// request's context is done.
func DefaultShouldRetry(ctx context.Context, resp *http.Response, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
		return true
	}
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return true
	}
	return resp.StatusCode >= 500 && resp.StatusCode != http.StatusNotImplemented
}

func (c *httpClient) doWithRetry(req *http.Request) (*http.Response, error) {
	policy := c.config.retryPolicy
	if policy == nil || policy.MaxRetries <= 0 {
		return c.do(req)
	}

	shouldRetry := policy.ShouldRetry
	if shouldRetry == nil {
		shouldRetry = DefaultShouldRetry
	}

	minBackoff := policy.MinBackoff
	if minBackoff <= 0 {
		minBackoff = defaultRetryMinBackoff
	}
	maxBackoff := policy.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultRetryMaxBackoff
	}
	if maxBackoff < minBackoff {
		maxBackoff = minBackoff
	}

	ctx := req.Context()
	replayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil

	for attempt := 0; ; attempt++ {
		resp, err := c.do(req)

		if attempt >= policy.MaxRetries || !replayable || !shouldRetry(ctx, resp, err) {
			return resp, err
		}

		wait := retryBackoff(attempt, minBackoff, maxBackoff, resp)

		if resp != nil {
			_, _ = io.CopyN(io.Discard, resp.Body, retryDrainLimit)
			_ = resp.Body.Close()
		}

		if c.config.debug {
			c.logger.Debug("retrying request to %s in %s (retry %d of %d)", req.URL, wait, attempt+1, policy.MaxRetries)
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}

		if req.GetBody != nil && req.Body != nil && req.Body != http.NoBody {
			body, bodyErr := req.GetBody()
			if bodyErr != nil {
				return nil, bodyErr
			}
			req.Body = body
		}
	}
}

// retryBackoff returns how long to wait before retry number attempt+1. A
// Retry-After header given in seconds on a 429 or 503 response wins over the
// exponential backoff; both are capped at maxBackoff.
func retryBackoff(attempt int, minBackoff, maxBackoff time.Duration, resp *http.Response) time.Duration {
	if resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs >= 0 {
			wait := time.Duration(secs) * time.Second
			if wait > maxBackoff {
				wait = maxBackoff
			}
			return wait
		}
	}

	wait := float64(minBackoff) * math.Pow(2, float64(attempt))
	if wait > float64(maxBackoff) {
		return maxBackoff
	}
	return time.Duration(wait)
}
