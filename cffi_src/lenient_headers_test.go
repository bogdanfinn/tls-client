package tls_client_cffi_src

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"testing"

	http "github.com/bogdanfinn/fhttp"
)

// The header name uses U+2010 hyphens, which the header parser rejects (#150).
func TestLenientResponseHeadersFromJSON(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nStrict\u2010Transport\u2010Security: x\r\nX-Ok: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				}
			}()
		}
	}()

	for payload, wantOk := range map[string]bool{
		`{"tlsClientIdentifier":"chrome_152","requestMethod":"GET","timeoutSeconds":10}`:                                                    false,
		`{"tlsClientIdentifier":"chrome_152","requestMethod":"GET","timeoutSeconds":10,"transportOptions":{"lenientResponseHeaders":true}}`: true,
	} {
		var input RequestInput
		if err := json.Unmarshal([]byte(payload), &input); err != nil {
			t.Fatal(err)
		}
		input.RequestUrl = "http://" + ln.Addr().String() + "/"

		client, _, _, cErr := CreateClient(input)
		if cErr != nil {
			t.Fatal(cErr)
		}
		req, cErr := BuildRequest(input)
		if cErr != nil {
			t.Fatal(cErr)
		}
		resp, err := client.Do(req)
		if (err == nil) != wantOk {
			t.Fatalf("%s: err = %v, want success %v", payload, err, wantOk)
		}
		if err == nil {
			if got := resp.Header.Get("X-Ok"); got != "1" {
				t.Errorf("X-Ok = %q", got)
			}
			resp.Body.Close()
		}
	}
}
