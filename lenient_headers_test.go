package tls_client

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
)

// issue150Response has a header name with U+2010 hyphens, which Go's header
// parser rejects (issue #150).
const issue150Response = "HTTP/1.1 200 OK\r\n" +
	"x-lower: a\r\n" +
	"Strict‐Transport‐Security: max‐age=63072000\r\n" +
	"X-Mixed-Case: b\r\n" +
	"Content-Length: 2\r\n" +
	"Connection: close\r\n" +
	"\r\n" +
	"ok"

// serveMalformedHTTP1 answers every request with response, written as is.
func serveMalformedHTTP1(t *testing.T, response string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				_, _ = io.WriteString(c, response)
			}(c)
		}
	}()
	return "http://" + ln.Addr().String() + "/"
}

func getMalformed(t *testing.T, url string, opts *TransportOptions) (*http.Response, error) {
	t.Helper()
	options := []HttpClientOption{WithClientProfile(profiles.Chrome_133), WithInsecureSkipVerify()}
	if opts != nil {
		options = append(options, WithTransportOptions(opts))
	}
	client, err := NewHttpClient(NewNoopLogger(), options...)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(url)
	if err == nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	return resp, err
}

func TestMalformedResponseHeaderFailsByDefault(t *testing.T) {
	_, err := getMalformed(t, serveMalformedHTTP1(t, issue150Response), nil)
	if err == nil || !strings.Contains(err.Error(), "malformed MIME header line") {
		t.Fatalf("err = %v, want malformed MIME header line", err)
	}
}

func TestLenientResponseHeadersOption(t *testing.T) {
	resp, err := getMalformed(t, serveMalformedHTTP1(t, issue150Response), &TransportOptions{LenientResponseHeaders: true})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "ok" || resp.Header.Get("X-Mixed-Case") != "b" {
		t.Fatalf("status %d, body %q, headers %v", resp.StatusCode, body, resp.Header)
	}
}
