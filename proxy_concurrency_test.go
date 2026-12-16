package tls_client

import (
	"io"
	"sync"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
)

func TestConcurrentSetProxyAndRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { w.Write([]byte("local")) }))
	defer srv.Close()
	c, err := NewHttpClient(nil, WithForceHttp1())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			r, e := c.Get(srv.URL)
			if e != nil {
				t.Error(e)
				return
			}
			b, e := io.ReadAll(r.Body)
			r.Body.Close()
			if e != nil || string(b) != "local" {
				t.Errorf("unexpected response %q %v", b, e)
			}
			_ = c.GetDialer()
			_ = c.GetProxy()
			_ = c.GetTLSDialer()
		}
	}()
	for i := 0; i < 100; i++ {
		if err := c.SetProxy(""); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
}

type closeRecorder struct {
	closed int
}

func (r *closeRecorder) Close() error { r.closed++; return nil }
func (*closeRecorder) RoundTrip(*http.Request) (*http.Response, error) {
	panic("unexpected traffic through recorder")
}

func TestSetProxyRetiresTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "still readable")
	}))
	defer srv.Close()
	for _, requests := range []int{0, 2} {
		client, err := NewHttpClient(nil, WithForceHttp1())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		rt := client.(*httpClient).Transport.(*roundTripper)
		recorder := &closeRecorder{}
		rt.cachedTransports["unused.invalid:443"] = recorder
		var bodies []io.ReadCloser
		for i := 0; i < requests; i++ {
			resp, err := client.Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			bodies = append(bodies, resp.Body)
		}
		if err := client.SetProxy("unsupported://localhost:8080"); err == nil || recorder.closed != 0 {
			t.Fatal("rejected proxy should leave the original transport intact")
		}
		if err := client.SetProxy("http://localhost:8080"); err != nil {
			t.Fatal(err)
		}
		for _, body := range bodies {
			if recorder.closed != 0 {
				t.Fatal("closed while responses are active")
			}
			data, err := io.ReadAll(body)
			if err != nil || string(data) != "still readable" {
				t.Fatalf("reading old response: %q %v", data, err)
			}
			body.Close()
			body.Close()
		}
		if recorder.closed != 1 {
			t.Fatalf("transport closed %d times", recorder.closed)
		}
	}
}
