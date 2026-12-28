package tls_client_cffi_src

import (
	"reflect"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

func TestBuildRequestBrowserHeaders(t *testing.T) {
	want, _ := tls_client.BrowserHeaders(profiles.Chrome_152)

	req, err := BuildRequest(RequestInput{
		TLSClientIdentifier: "chrome_152",
		WithBrowserHeaders:  true,
		RequestUrl:          "https://example.com/",
		RequestMethod:       http.MethodGet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(req.Header, want) {
		t.Fatalf("got %v\nwant %v", req.Header, want)
	}
}

func TestBuildRequestBrowserHeadersUserHeadersWin(t *testing.T) {
	req, err := BuildRequest(RequestInput{
		TLSClientIdentifier: "chrome_152",
		WithBrowserHeaders:  true,
		Headers:             map[string]string{"user-agent": "x"},
		RequestUrl:          "https://example.com/",
		RequestMethod:       http.MethodGet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := req.Header["user-agent"]; len(got) != 1 || got[0] != "x" || len(req.Header["sec-ch-ua"]) != 0 {
		t.Fatalf("got %v", req.Header)
	}
}

func TestBuildRequestBrowserHeadersCustomClient(t *testing.T) {
	req, err := BuildRequest(RequestInput{
		CustomTlsClient:    &CustomTlsClient{},
		WithBrowserHeaders: true,
		RequestUrl:         "https://example.com/",
		RequestMethod:      http.MethodGet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Header["User-Agent"]) != 0 {
		t.Fatalf("custom client got browser headers: %v", req.Header)
	}
}

func TestBuildRequestWithoutBrowserHeadersUnchanged(t *testing.T) {
	req, err := BuildRequest(RequestInput{
		TLSClientIdentifier: "chrome_152",
		HeaderOrder:         []string{"accept"},
		RequestUrl:          "https://example.com/",
		RequestMethod:       http.MethodGet,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := http.Header{http.HeaderOrderKey: {"accept"}}
	if !reflect.DeepEqual(req.Header, want) {
		t.Fatalf("got %v, want %v", req.Header, want)
	}
}

func TestBuildRequestBrowserHeadersNoPriorityOverHTTP1(t *testing.T) {
	for _, input := range []RequestInput{
		{RequestUrl: "http://example.com/"},
		{RequestUrl: "https://example.com/", ForceHttp1: true},
	} {
		input.TLSClientIdentifier = "chrome_152"
		input.WithBrowserHeaders = true
		input.RequestMethod = http.MethodGet

		req, err := BuildRequest(input)
		if err != nil {
			t.Fatal(err)
		}
		if len(req.Header["User-Agent"]) != 1 || len(req.Header["priority"]) != 0 {
			t.Errorf("%s forceHttp1=%v: got %v", input.RequestUrl, input.ForceHttp1, req.Header)
		}
	}
}

func TestBuildRequestBrowserHeadersKeepHostOverride(t *testing.T) {
	host := "other.example"
	req, err := BuildRequest(RequestInput{
		TLSClientIdentifier: "chrome_152",
		WithBrowserHeaders:  true,
		RequestHostOverride: &host,
		RequestUrl:          "https://example.com/",
		RequestMethod:       http.MethodGet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if req.Host != host || len(req.Header["User-Agent"]) != 1 {
		t.Fatalf("got host %q, headers %v", req.Host, req.Header)
	}
}
