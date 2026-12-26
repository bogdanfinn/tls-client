package tls_client

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"reflect"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/fhttp/http2/hpack"
	"github.com/bogdanfinn/tls-client/profiles"
)

const rawHeaderResponse = "HTTP/1.1 200 OK\r\n" +
	"x-lower: a\r\n" +
	"X-Mixed-Case: b\r\n" +
	"x-lower: c\r\n" +
	"Content-Length: 2\r\n" +
	"Connection: close\r\n" +
	"\r\n" +
	"ok"

// serveRawHTTP1 answers every request with response, written as is.
func serveRawHTTP1(t *testing.T, response string) string {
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

func getWithTransportOptions(t *testing.T, url string, opts *TransportOptions) (*http.Response, error) {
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

func TestRawResponseHeadersOffByDefault(t *testing.T) {
	resp, err := getWithTransportOptions(t, serveRawHTTP1(t, rawHeaderResponse), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.RawHeaders != nil {
		t.Fatalf("RawHeaders = %v without capture", resp.RawHeaders)
	}
}

func TestCaptureRawResponseHeadersOptionHTTP1(t *testing.T) {
	resp, err := getWithTransportOptions(t, serveRawHTTP1(t, rawHeaderResponse), &TransportOptions{CaptureRawResponseHeaders: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []http.RawHeader{
		{Name: "x-lower", Value: "a"},
		{Name: "X-Mixed-Case", Value: "b"},
		{Name: "x-lower", Value: "c"},
		{Name: "Content-Length", Value: "2"},
		{Name: "Connection", Value: "close"},
	}
	if !reflect.DeepEqual(resp.RawHeaders, want) {
		t.Fatalf("RawHeaders = %v, want %v", resp.RawHeaders, want)
	}
}

// serveHTTP2Headers answers each request with x-b, x-a, x-b in that order.
func serveHTTP2Headers(t *testing.T) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{testCert(t)},
		NextProtos:   []string{http2.NextProtoTLS},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil {
			return
		}
		fr := http2.NewFramer(conn, conn)
		if err := fr.WriteSettings(); err != nil {
			return
		}
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = fr.WriteSettingsAck()
				}
			case *http2.HeadersFrame:
				var block bytes.Buffer
				enc := hpack.NewEncoder(&block)
				for _, hf := range [][2]string{{":status", "200"}, {"x-b", "1"}, {"x-a", "2"}, {"x-b", "3"}} {
					_ = enc.WriteField(hpack.HeaderField{Name: hf[0], Value: hf[1]})
				}
				_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true})
			}
		}
	}()
	return "https://" + ln.Addr().String() + "/"
}

func TestCaptureRawResponseHeadersOptionHTTP2(t *testing.T) {
	resp, err := getWithTransportOptions(t, serveHTTP2Headers(t), &TransportOptions{CaptureRawResponseHeaders: true})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("proto = %s, want HTTP/2", resp.Proto)
	}
	want := []http.RawHeader{{Name: "x-b", Value: "1"}, {Name: "x-a", Value: "2"}, {Name: "x-b", Value: "3"}}
	if !reflect.DeepEqual(resp.RawHeaders, want) {
		t.Fatalf("RawHeaders = %v, want %v", resp.RawHeaders, want)
	}
}
