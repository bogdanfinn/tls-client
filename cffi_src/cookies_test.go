package tls_client_cffi_src

import (
	"encoding/json"
	"net/url"
	"reflect"
	"sort"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/cookiejar"
	tls_client "github.com/bogdanfinn/tls-client"
)

func newSessionWithJar(t *testing.T) tls_client.HttpClient {
	t.Helper()
	client, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), tls_client.WithCookieJar(tls_client.NewCookieJar()))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// as a map of name to value per host, so the comparison ignores the order the
// jar happens to store cookies in.
func flatten(all map[string][]Cookie) map[string]map[string]string {
	out := make(map[string]map[string]string)
	for host, cookies := range all {
		out[host] = make(map[string]string)
		for _, c := range cookies {
			out[host][c.Name] = c.Value
		}
	}
	return out
}

func TestAllCookiesFromSessionExportsTheWholeJar(t *testing.T) {
	client := newSessionWithJar(t)
	a, _ := url.Parse("https://example.com/")
	b, _ := url.Parse("https://other.org/")
	client.SetCookies(a, []*http.Cookie{{Name: "s", Value: "1"}, {Name: "t", Value: "2"}})
	client.SetCookies(b, []*http.Cookie{{Name: "u", Value: "3"}})

	all, err := AllCookiesFromSession(client)
	if err != nil {
		t.Fatal(err)
	}

	got := flatten(all)
	if len(got) != 2 {
		t.Fatalf("exported %d hosts, want 2: %v", len(got), got)
	}
	if got["example.com"]["s"] != "1" || got["example.com"]["t"] != "2" {
		t.Errorf("example.com: %v", got["example.com"])
	}
	if got["other.org"]["u"] != "3" {
		t.Errorf("other.org: %v", got["other.org"])
	}

	// getCookiesFromSession only sees one URL; the control is that this saw both.
	if only := client.GetCookies(a); len(only) != 2 {
		t.Errorf("the single-URL read returned %d cookies, so the two-host export is the new part", len(only))
	}
}

func TestSetCookiesToSessionRoundTrips(t *testing.T) {
	src := newSessionWithJar(t)
	a, _ := url.Parse("https://example.com/")
	b, _ := url.Parse("https://other.org/")
	src.SetCookies(a, []*http.Cookie{{Name: "s", Value: "1"}, {Name: "t", Value: "2"}})
	src.SetCookies(b, []*http.Cookie{{Name: "u", Value: "3"}})

	exported, err := AllCookiesFromSession(src)
	if err != nil {
		t.Fatal(err)
	}

	dst := newSessionWithJar(t)
	after, err := SetCookiesToSession(dst, exported)
	if err != nil {
		t.Fatal(err)
	}

	// The returned state and a fresh read of the destination agree, and both
	// equal what was exported.
	reread, err := AllCookiesFromSession(dst)
	if err != nil {
		t.Fatal(err)
	}
	want := flatten(exported)
	for label, got := range map[string]map[string]map[string]string{"returned": flatten(after), "reread": flatten(reread)} {
		if len(got) != len(want) {
			t.Fatalf("%s: %d hosts, want %d", label, len(got), len(want))
		}
		for host, cookies := range want {
			for name, value := range cookies {
				if got[host][name] != value {
					t.Errorf("%s: %s %s = %q, want %q", label, host, name, got[host][name], value)
				}
			}
		}
	}
}

func TestAllCookiesRefusesAJarItCannotEnumerate(t *testing.T) {
	// The control is the tls-client jar above, which enumerates. A jar with
	// only the two http.CookieJar methods cannot, and both functions say so
	// instead of returning nothing.
	plain, _ := cookiejar.New(nil)
	client, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), tls_client.WithCookieJar(struct{ http.CookieJar }{plain}))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := AllCookiesFromSession(client); err == nil {
		t.Error("AllCookiesFromSession did not refuse a jar it cannot enumerate")
	}
	if _, err := SetCookiesToSession(client, map[string][]Cookie{"example.com": {{Name: "s", Value: "1"}}}); err == nil {
		t.Error("SetCookiesToSession did not refuse a jar it cannot enumerate")
	}
}

func newDefaultSession(t *testing.T, input RequestInput) tls_client.HttpClient {
	t.Helper()
	id := t.Name() + time.Now().String()
	input.SessionId = &id
	input.TLSClientIdentifier = "chrome_146"
	client, _, _, clientErr := CreateClient(input)
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	t.Cleanup(func() { RemoveSession(id) })
	return client
}

// The default session of the shared library, with no jar option set, and the
// cookies passed on as JSON the way a caller of the library does.
func TestSetCookiesToSessionOnTheDefaultJar(t *testing.T) {
	src := newDefaultSession(t, RequestInput{})
	dst := newDefaultSession(t, RequestInput{})

	for _, base := range []string{"https://www.example.com", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		u, _ := url.Parse(base + "/app/login")
		src.SetCookies(u, []*http.Cookie{
			{Name: "default-path", Value: "1"},
			{Name: "root", Value: "2", Path: "/"},
			{Name: "max-age", Value: "3", Path: "/", MaxAge: 3600},
		})
	}
	u, _ := url.Parse("https://www.example.com/")
	src.SetCookies(u, []*http.Cookie{
		{Name: "domain", Value: "4", Domain: "example.com"},
		{Name: "secure", Value: "5", Secure: true},
	})

	exported, err := AllCookiesFromSession(src)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(exported)
	if err != nil {
		t.Fatal(err)
	}
	var imported map[string][]Cookie
	if err := json.Unmarshal(raw, &imported); err != nil {
		t.Fatal(err)
	}
	if _, err := SetCookiesToSession(dst, imported); err != nil {
		t.Fatal(err)
	}

	// The control for the comparison below: which cookies each URL gets is
	// known, so two empty jars cannot pass.
	want := map[string][]string{
		"https://www.example.com/app/x": {"default-path", "domain", "max-age", "root", "secure"},
		"http://www.example.com/":       {"domain", "max-age", "root"},
		"https://other.example.com/":    {"domain"},
		"http://127.0.0.1:8080/app/x":   {"default-path", "max-age", "root"},
		"http://[::1]:8080/":            {"max-age", "root"},
	}
	for target, names := range want {
		u, _ := url.Parse(target)
		for label, client := range map[string]tls_client.HttpClient{"source": src, "destination": dst} {
			var got []string
			for _, c := range client.GetCookies(u) {
				got = append(got, c.Name)
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, names) {
				t.Errorf("%s, %s: %v, want %v", label, target, got, names)
			}
		}
	}
}

func TestAllCookiesRefusesASessionWithoutAJar(t *testing.T) {
	client := newDefaultSession(t, RequestInput{WithoutCookieJar: true})

	if _, err := AllCookiesFromSession(client); err == nil {
		t.Error("AllCookiesFromSession did not refuse a session without a jar")
	}
	if _, err := SetCookiesToSession(client, nil); err == nil {
		t.Error("SetCookiesToSession did not refuse a session without a jar")
	}
}
