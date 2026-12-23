package tls_client_cffi_src

import (
	"path/filepath"
	"strings"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
)

// Input the caller got wrong has to come back as an error. These used to panic, which ends the
// process that loaded the shared library.

func TestBuildRequest_HostOverrideWithInvalidRequest(t *testing.T) {
	host := "example.com"

	for name, input := range map[string]RequestInput{
		"url":    {RequestMethod: http.MethodGet, RequestUrl: "http://[::1", RequestHostOverride: &host},
		"method": {RequestMethod: "B AD", RequestUrl: "http://127.0.0.1/", RequestHostOverride: &host},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := BuildRequest(input)
			if err == nil {
				t.Fatalf("want an error, got request %v", req)
			}
		})
	}
}

func TestBuildRequest_HostOverride(t *testing.T) {
	host := "example.com"

	req, err := BuildRequest(RequestInput{RequestMethod: http.MethodGet, RequestUrl: "http://127.0.0.1/", RequestHostOverride: &host})
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	if req.Host != host {
		t.Fatalf("got host %q, want %q", req.Host, host)
	}
}

func TestBuildResponse_InvalidStreamOutputBlockSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	for _, blockSize := range []int{-1, 0} {
		resp, err := http.Get(srv.URL)
		if err != nil {
			t.Fatalf("http.Get: %v", err)
		}

		path := filepath.Join(t.TempDir(), "out")
		_, clientErr := BuildResponse("", false, resp, nil, RequestInput{StreamOutputPath: &path, StreamOutputBlockSize: &blockSize})
		if clientErr == nil || !strings.Contains(clientErr.Error(), "streamOutputBlockSize") {
			t.Fatalf("block size %d: want a streamOutputBlockSize error, got %v", blockSize, clientErr)
		}
	}
}

func TestCreateClient_CustomTlsClientWithIncompleteJa3(t *testing.T) {
	for _, ja3 := range []string{"", "771", "771,4865,0,29"} {
		_, _, _, err := CreateClient(RequestInput{CustomTlsClient: &CustomTlsClient{Ja3String: ja3}})
		if err == nil || !strings.Contains(err.Error(), "not a valid ja3 string") {
			t.Fatalf("ja3 %q: want an invalid ja3 string error, got %v", ja3, err)
		}
	}
}

// A client that could not be built must not stay in the session storage: closing the session
// would call Close on nil, and later requests on it could never succeed.
func TestCreateClient_FailedClientIsNotStored(t *testing.T) {
	sessionId, badProxy, proxy := "failed-client", "not a proxy", "http://127.0.0.1:1"

	if _, _, _, err := CreateClient(RequestInput{SessionId: &sessionId, ProxyUrl: &badProxy}); err == nil {
		t.Fatal("want an error for an invalid proxy url")
	}
	if _, err := GetClient(sessionId); err == nil {
		t.Fatal("the failed client was stored")
	}
	RemoveSession(sessionId)

	if _, _, _, err := CreateClient(RequestInput{SessionId: &sessionId, ProxyUrl: &badProxy}); err == nil {
		t.Fatal("want an error for an invalid proxy url")
	}
	if _, _, _, err := CreateClient(RequestInput{SessionId: &sessionId, ProxyUrl: &proxy}); err != nil {
		t.Fatalf("the session should work once its input is valid: %v", err)
	}
	ClearSessionCache()
}
