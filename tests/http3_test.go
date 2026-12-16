package tests

import (
	"crypto/x509"
	"io"
	"net"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
	"github.com/bogdanfinn/quic-go-utls/http3"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

func TestHTTP3(t *testing.T) {
	checkHTTPProtocol(t, 3, tls_client.WithProtocolRacing())
}

func TestDisableHTTP3(t *testing.T) {
	checkHTTPProtocol(t, 2, tls_client.WithDisableHttp3())
}

// Serve HTTP/2 and HTTP/3 at the same address. Check both ends of the
// connection without relying on a public site's latency or page wording.
func checkHTTPProtocol(t *testing.T, want int, option tls_client.HttpClientOption) {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	})
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	conn, err := net.ListenPacket("udp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	h3 := &http3.Server{Handler: handler, TLSConfig: server.TLS.Clone()}
	done := make(chan error, 1)
	go func() { done <- h3.Serve(conn) }()
	defer func() {
		h3.Close()
		if err := <-done; err != nil && err != http.ErrServerClosed {
			t.Errorf("HTTP/3 server: %v", err)
		}
	}()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := tls_client.NewHttpClient(nil,
		tls_client.WithClientProfile(profiles.Chrome_144),
		tls_client.WithTimeoutSeconds(10),
		tls_client.WithTransportOptions(&tls_client.TransportOptions{RootCAs: roots}),
		option,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProtoMajor != want || string(body) != resp.Proto {
		t.Fatalf("expected HTTP/%d, client reported %s and server reported %q", want, resp.Proto, body)
	}
}
