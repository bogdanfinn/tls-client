package tls_client

import (
	"encoding/json"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
	"github.com/bogdanfinn/tls-client/profiles"
)

// echoHeaders answers with the request headers it received as JSON.
func echoHeaders(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(r.Header)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func sendAndEcho(t *testing.T, client HttpClient, url string, header http.Header) http.Header {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = header
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	got := http.Header{}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func newBrowserHeaderClient(t *testing.T, profile profiles.ClientProfile, opts ...HttpClientOption) HttpClient {
	t.Helper()
	opts = append([]HttpClientOption{WithTimeoutSeconds(10), WithClientProfile(profile)}, opts...)
	c, err := NewHttpClient(NewNoopLogger(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWithBrowserHeadersAddsWhenEmpty(t *testing.T) {
	srv := echoHeaders(t)
	want, _ := BrowserHeaders(profiles.Chrome_152)
	c := newBrowserHeaderClient(t, profiles.Chrome_152, WithBrowserHeaders())

	got := sendAndEcho(t, c, srv.URL, nil)
	if got.Get("User-Agent") != want["user-agent"][0] || got.Get("Sec-Ch-Ua") == "" {
		t.Fatalf("server saw %v", got)
	}
}

func TestWithBrowserHeadersIgnoresOrderKeysOnly(t *testing.T) {
	srv := echoHeaders(t)
	c := newBrowserHeaderClient(t, profiles.Chrome_152, WithBrowserHeaders())

	got := sendAndEcho(t, c, srv.URL, http.Header{http.HeaderOrderKey: nil, http.PHeaderOrderKey: nil})
	if got.Get("Sec-Ch-Ua") == "" {
		t.Fatalf("an order-only header map should still get browser headers, server saw %v", got)
	}
}

func TestWithBrowserHeadersRespectsUserHeaders(t *testing.T) {
	srv := echoHeaders(t)
	c := newBrowserHeaderClient(t, profiles.Chrome_152, WithBrowserHeaders())

	got := sendAndEcho(t, c, srv.URL, http.Header{"user-agent": {"mine"}})
	if got.Get("User-Agent") != "mine" || got.Get("Sec-Ch-Ua") != "" {
		t.Fatalf("user headers were changed, server saw %v", got)
	}
}

func TestWithBrowserHeadersLosesToDefaultHeaders(t *testing.T) {
	srv := echoHeaders(t)
	c := newBrowserHeaderClient(t, profiles.Chrome_152, WithBrowserHeaders(),
		WithDefaultHeaders(http.Header{"x-default": {"1"}}))

	got := sendAndEcho(t, c, srv.URL, nil)
	if got.Get("X-Default") != "1" || got.Get("Sec-Ch-Ua") != "" {
		t.Fatalf("default headers should win, server saw %v", got)
	}
}

func TestWithBrowserHeadersOffByDefault(t *testing.T) {
	srv := echoHeaders(t)
	c := newBrowserHeaderClient(t, profiles.Chrome_152)

	got := sendAndEcho(t, c, srv.URL, nil)
	if got.Get("Sec-Ch-Ua") != "" {
		t.Fatalf("browser headers sent without the option: %v", got)
	}
}

func TestWithBrowserHeadersAppProfile(t *testing.T) {
	srv := echoHeaders(t)
	c := newBrowserHeaderClient(t, profiles.Okhttp4Android13, WithBrowserHeaders())

	got := sendAndEcho(t, c, srv.URL, nil)
	if got.Get("Sec-Ch-Ua") != "" {
		t.Fatalf("app profile got browser headers: %v", got)
	}
}
