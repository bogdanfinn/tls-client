package tls_client_cffi_src

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"

	http "github.com/bogdanfinn/fhttp"
)

func TestBuildRawResponseHeadHTTP1(t *testing.T) {
	resp := &http.Response{
		Proto:  "HTTP/1.1",
		Status: "200 OK",
		Header: http.Header{
			"Set-Cookie":   {"a", "b"},
			"Content-Type": {"text/html"},
		},
	}
	want := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: a\r\nSet-Cookie: b\r\n\r\n"
	if got := buildRawResponseHead(resp); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestBuildRawResponseHeadHTTP2(t *testing.T) {
	resp := &http.Response{Proto: "HTTP/2.0", Status: "404 Not Found", Header: http.Header{}}
	if got := buildRawResponseHead(resp); !strings.HasPrefix(got, "HTTP/2.0 404 Not Found\r\n") || !strings.HasSuffix(got, "\r\n\r\n") {
		t.Fatalf("got %q", got)
	}
}

func TestBuildRawResponseHeadStatusOnlyCode(t *testing.T) {
	resp := &http.Response{Proto: "HTTP/1.1", Status: "200", Header: http.Header{}}
	if got := buildRawResponseHead(resp); got != "HTTP/1.1 200\r\n\r\n" {
		t.Fatalf("got %q", got)
	}
}

func newTestResponse() *http.Response {
	return &http.Response{
		Proto:        "HTTP/1.1",
		Status:       "200 OK",
		StatusCode:   200,
		Header:       http.Header{"Content-Type": {"text/plain"}},
		Body:         io.NopCloser(strings.NewReader("hello")),
		Uncompressed: true,
	}
}

func TestBuildResponseRawFlag(t *testing.T) {
	off, cErr := BuildResponse("", false, newTestResponse(), nil, RequestInput{})
	if cErr != nil {
		t.Fatal(cErr)
	}
	if off.RawResponse != "" {
		t.Fatalf("rawResponse set without the flag: %q", off.RawResponse)
	}

	on, cErr := BuildResponse("", false, newTestResponse(), nil, RequestInput{WithRawResponse: true})
	if cErr != nil {
		t.Fatal(cErr)
	}
	if on.RawResponse != "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" {
		t.Fatalf("rawResponse = %q", on.RawResponse)
	}
	if on.Body != "hello" || off.Body != "hello" {
		t.Fatalf("body changed: %q / %q", on.Body, off.Body)
	}
}

// serveWireResponse answers every connection with response, written as is.
func serveWireResponse(t *testing.T, response string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
					_, _ = io.WriteString(conn, response)
				}
			}()
		}
	}()
	return "http://" + ln.Addr().String() + "/"
}

// The session is created by a request without the flag. A later request with it
// must still get the headers in wire order and case.
func TestRawResponseKeepsWireOrderInExistingSession(t *testing.T) {
	head := "HTTP/1.1 200 OK\r\nx-lower: 1\r\nContent-Length: 2\r\nA-First: 2\r\nx-lower: 3\r\nConnection: close\r\n\r\n"
	url := serveWireResponse(t, head+"ok")
	sessionId := "raw-response-wire-order"
	t.Cleanup(func() { RemoveSession(sessionId) })

	for _, withRaw := range []bool{false, true} {
		input := RequestInput{
			SessionId:           &sessionId,
			TLSClientIdentifier: "chrome_152",
			RequestUrl:          url,
			RequestMethod:       http.MethodGet,
			TimeoutSeconds:      10,
			WithRawResponse:     withRaw,
		}
		client, _, _, cErr := CreateClient(input)
		if cErr != nil {
			t.Fatal(cErr)
		}
		req, cErr := BuildRequest(input)
		if cErr != nil {
			t.Fatal(cErr)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		out, cErr := BuildResponse(sessionId, true, resp, nil, input)
		if cErr != nil {
			t.Fatal(cErr)
		}
		want := ""
		if withRaw {
			want = head
		}
		if out.RawResponse != want {
			t.Fatalf("withRawResponse=%v: got %q\nwant %q", withRaw, out.RawResponse, want)
		}
	}
}
