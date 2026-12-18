package tls_client_cffi_src

import (
	"net/url"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
	"github.com/google/uuid"
)

// Regression coverage for #258. A response cookie must be visible both
// immediately after Do and through a subsequent lookup by session ID.
func TestSessionStoresResponseCookie(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "guest_tkt=example; Domain=localhost; Path=/; Max-Age=31536000; SameSite=Lax; Secure")
	}))
	defer srv.Close()

	// The default jar rejects explicit Domain attributes on IP addresses.
	endpoint, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	endpoint.Host = "localhost:" + endpoint.Port()
	endpoint.Path = "/auth/whoami"

	for _, tc := range []struct {
		name   string
		custom bool
	}{{"default", false}, {"custom", true}} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.NewString()
			input := RequestInput{
				SessionId:           &id,
				RequestMethod:       http.MethodGet,
				RequestUrl:          endpoint.String(),
				TLSClientIdentifier: "chrome_133",
				InsecureSkipVerify:  true,
				TimeoutSeconds:      10,
				WithCustomCookieJar: tc.custom,
			}
			client, _, _, clientErr := CreateClient(input)
			if clientErr != nil {
				t.Fatal(clientErr)
			}
			defer RemoveSession(id)
			req, reqErr := BuildRequest(input)
			if reqErr != nil {
				t.Fatal(reqErr)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()

			check := func(cookies []*http.Cookie) {
				t.Helper()
				if len(cookies) != 1 || cookies[0].Name != "guest_tkt" || cookies[0].Value != "example" {
					t.Fatalf("expected guest_tkt from Set-Cookie, got %v", cookies)
				}
			}
			check(client.GetCookies(resp.Request.URL))
			stored, err := GetClient(id)
			if err != nil {
				t.Fatal(err)
			}
			check(stored.GetCookies(resp.Request.URL))
		})
	}
}
