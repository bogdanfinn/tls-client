package tls_client

import (
	"bufio"
	"compress/gzip"
	"crypto/tls"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/fhttp/http2/hpack"
	"github.com/bogdanfinn/fhttp/httptest"
	"github.com/bogdanfinn/tls-client/profiles"
)

// Chrome 152 on Windows, top-level navigation, read off the wire for #273.
var chrome152HTTP2 = []string{
	`sec-ch-ua: "Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"`,
	`sec-ch-ua-mobile: ?0`,
	`sec-ch-ua-platform: "Windows"`,
	`upgrade-insecure-requests: 1`,
	`user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36`,
	`accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7`,
	`sec-fetch-site: none`,
	`sec-fetch-mode: navigate`,
	`sec-fetch-user: ?1`,
	`sec-fetch-dest: document`,
	`accept-encoding: gzip, deflate, br, zstd`,
	`accept-language: en-US,en;q=0.9`,
	`priority: u=0, i`,
}

var chrome152HTTP1 = []string{
	`Host: HOST`,
	`Connection: keep-alive`,
	`sec-ch-ua: "Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"`,
	`sec-ch-ua-mobile: ?0`,
	`sec-ch-ua-platform: "Windows"`,
	`Upgrade-Insecure-Requests: 1`,
	`User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36`,
	`Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7`,
	`Sec-Fetch-Site: none`,
	`Sec-Fetch-Mode: navigate`,
	`Sec-Fetch-User: ?1`,
	`Sec-Fetch-Dest: document`,
	`Accept-Encoding: gzip, deflate, br, zstd`,
	`Accept-Language: en-US,en;q=0.9`,
}

func TestBrowserHeadersMatchChromeCaptureHTTP2(t *testing.T) {
	got := wireHeaders(t, "h2", WithClientProfile(profiles.Chrome_152))
	compareLines(t, got, chrome152HTTP2)
}

func TestBrowserHeadersMatchChromeCaptureHTTP1(t *testing.T) {
	got := wireHeaders(t, "http/1.1", WithClientProfile(profiles.Chrome_152), WithForceHttp1())
	compareLines(t, got, chrome152HTTP1)
}

// Brave leaves application/signed-exchange out of accept and sends sec-gpc
// right after it.
func TestBrowserHeadersBraveOnTheWire(t *testing.T) {
	got := wireHeaders(t, "h2", WithClientProfile(profiles.Brave_146))
	for i, line := range got {
		if !strings.HasPrefix(line, "accept: ") {
			continue
		}
		if strings.Contains(line, "signed-exchange") {
			t.Errorf("Brave sent %q", line)
		}
		if i+1 >= len(got) || got[i+1] != "sec-gpc: 1" {
			t.Errorf("no sec-gpc after accept: %v", got)
		}
		return
	}
	t.Fatalf("no accept header: %v", got)
}

// The template sets accept-encoding, the body must arrive decoded anyway.
func TestWithBrowserHeadersBodyIsDecoded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, "plain")
		_ = zw.Close()
	}))
	defer srv.Close()

	resp, err := newBrowserHeaderClient(t, profiles.Chrome_152, WithBrowserHeaders()).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "plain" {
		t.Fatalf("body = %q, err = %v", body, err)
	}
}

func compareLines(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// wireHeaders sends one request WithBrowserHeaders to a server that speaks only
// proto and returns its header lines in arrival order, without pseudo-headers
// and with the address replaced by HOST.
func wireHeaders(t *testing.T, proto string, options ...HttpClientOption) []string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{testCert(t)},
		NextProtos:   []string{proto},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	lines := make(chan []string, 1)
	go func() {
		defer close(lines)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		var got []string
		if proto == "h2" {
			got = readHTTP2Headers(conn)
		} else {
			got = readHTTP1Headers(conn)
		}
		lines <- got
		// Read until the client closes. Closing with unread data would reset
		// the connection before the client has read the response.
		_, _ = io.Copy(io.Discard, conn)
	}()

	options = append(options, WithBrowserHeaders(), WithInsecureSkipVerify(), WithTimeoutSeconds(10))
	client, err := NewHttpClient(NewNoopLogger(), options...)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	resp, err := client.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	got := <-lines
	for i := range got {
		got[i] = strings.ReplaceAll(got[i], ln.Addr().String(), "HOST")
	}
	return got
}

func readHTTP1Headers(conn net.Conn) []string {
	br := bufio.NewReader(conn)
	if _, err := br.ReadString('\n'); err != nil {
		return nil
	}
	var got []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil
		}
		if line = strings.TrimRight(line, "\r\n"); line == "" {
			break
		}
		got = append(got, line)
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	return got
}

func readHTTP2Headers(conn net.Conn) []string {
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		return nil
	}
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(65536, nil)
	if err := fr.WriteSettings(); err != nil {
		return nil
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return nil
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			var got []string
			for _, hf := range f.RegularFields() {
				got = append(got, hf.Name+": "+hf.Value)
			}
			var block strings.Builder
			_ = hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: []byte(block.String()), EndHeaders: true, EndStream: true})
			return got
		}
	}
}
