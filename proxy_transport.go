package tls_client

import (
	"io"
	"sync"

	http "github.com/bogdanfinn/fhttp"
)

// One counter per transport in use. SetProxy detaches the counter, leaving
// the last outstanding request responsible for closing the retired transport.
// All counter and activeTransport accesses are protected by proxyMu.
type transportUse struct {
	requests int
}

func (c *httpClient) doWithTransport(req *http.Request) (*http.Response, error) {
	c.proxyMu.Lock()
	client := c.Client
	if c.activeTransport == nil {
		c.activeTransport = &transportUse{}
	}
	use := c.activeTransport
	use.requests++
	c.proxyMu.Unlock()

	release := func() {
		c.proxyMu.Lock()
		use.requests--
		retired := use != c.activeTransport
		last := use.requests == 0
		if last && !retired {
			c.activeTransport = nil
		}
		c.proxyMu.Unlock()
		if retired && last {
			closeRetiredTransport(client.Transport)
		}
	}

	// Never hold proxyMu across dialers, redirect callbacks or network I/O.
	handedOff := false
	defer func() {
		if !handedOff {
			release()
		}
	}()
	resp, err := client.Do(req)
	if err != nil || resp.Body == nil || resp.Body == http.NoBody {
		return resp, err
	}

	body := &transportBody{ReadCloser: resp.Body, release: release}
	if writer, ok := resp.Body.(io.Writer); ok {
		// Preserve writable bodies on protocol upgrades.
		resp.Body = struct {
			*transportBody
			io.Writer
		}{body, writer}
	} else {
		resp.Body = body
	}
	handedOff = true
	return resp, nil
}

type transportBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *transportBody) Close() error {
	defer b.once.Do(b.release)
	return b.ReadCloser.Close()
}

func closeRetiredTransport(transport http.RoundTripper) {
	if rt, ok := transport.(*roundTripper); ok {
		rt.Close()
		return
	}
	closeTransport(transport)
}
