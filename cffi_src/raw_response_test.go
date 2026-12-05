package tls_client_cffi_src

import (
	"io"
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
