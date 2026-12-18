package tls_client_cffi_src

import (
	"errors"
	"net/url"
	"sort"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/cookiejar"
	"github.com/bogdanfinn/fhttp/httptest"
	tls_client "github.com/bogdanfinn/tls-client"
)

func newClientWithJar(t *testing.T, jar http.CookieJar) tls_client.HttpClient {
	t.Helper()
	opts := []tls_client.HttpClientOption{tls_client.WithTimeoutSeconds(10)}
	if jar != nil {
		opts = append(opts, tls_client.WithCookieJar(jar))
	}
	c, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func defaultSessionJar(t *testing.T) http.CookieJar {
	j, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return newListingJar(j)
}

func names(cookies []*http.Cookie) []string {
	var out []string
	for _, c := range cookies {
		out = append(out, c.Name+"="+c.Value+"@"+c.Domain+c.Path)
	}
	sort.Strings(out)
	return out
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func TestGetAllCookiesAcrossHostsDefaultJar(t *testing.T) {
	client := newClientWithJar(t, defaultSessionJar(t))

	client.SetCookies(mustURL("https://a.example/login"), []*http.Cookie{{Name: "sid", Value: "1", Path: "/"}})
	client.SetCookies(mustURL("https://www.b.example/x/y"), []*http.Cookie{
		{Name: "pref", Value: "dark"}, // default path /x
		{Name: "shared", Value: "2", Domain: ".b.example", Path: "/"},
		{Name: "sec", Value: "3", Path: "/", Secure: true},
	})

	got, err := GetAllCookies(client)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pref=dark@www.b.example/x", "sec=3@www.b.example/", "shared=2@b.example/", "sid=1@a.example/"}
	if g := names(got); len(g) != len(want) || !equal(g, want) {
		t.Fatalf("got %v\nwant %v", g, want)
	}
}

func TestGetAllCookiesDropsDeletedAndOverwritten(t *testing.T) {
	client := newClientWithJar(t, defaultSessionJar(t))
	u := mustURL("https://a.example/")

	client.SetCookies(u, []*http.Cookie{{Name: "keep", Value: "1"}, {Name: "gone", Value: "x"}})
	client.SetCookies(u, []*http.Cookie{{Name: "keep", Value: "2"}, {Name: "gone", Value: "", MaxAge: -1}})

	got, err := GetAllCookies(client)
	if err != nil {
		t.Fatal(err)
	}
	if g := names(got); !equal(g, []string{"keep=2@a.example/"}) {
		t.Fatalf("got %v", g)
	}
}

func TestGetAllCookiesFromResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "from_" + r.URL.Path[1:], Value: "v", Path: "/"})
	}))
	defer srv.Close()

	client := newClientWithJar(t, defaultSessionJar(t))
	for _, p := range []string{"/one", "/two"} {
		resp, err := client.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	got, err := GetAllCookies(client)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v, want 2 cookies", names(got))
	}
}

func TestGetAllCookiesCustomJar(t *testing.T) {
	client := newClientWithJar(t, tls_client.NewCookieJar())
	client.SetCookies(mustURL("https://a.example/"), []*http.Cookie{{Name: "sid", Value: "1", Path: "/"}})

	got, err := GetAllCookies(client)
	if err != nil {
		t.Fatal(err)
	}
	if g := names(got); !equal(g, []string{"sid=1@a.example/"}) {
		t.Fatalf("got %v", g)
	}
}

func TestGetAllCookiesWithoutJar(t *testing.T) {
	client := newClientWithJar(t, nil)
	client.SetCookieJar(nil)
	if _, err := GetAllCookies(client); !errors.Is(err, ErrCookieJarNotListable) {
		t.Fatalf("err = %v, want ErrCookieJarNotListable", err)
	}
}

func TestExportImportRoundTrip(t *testing.T) {
	src := newClientWithJar(t, defaultSessionJar(t))
	src.SetCookies(mustURL("https://a.example/"), []*http.Cookie{{Name: "sid", Value: "1", Path: "/"}})
	src.SetCookies(mustURL("https://b.example/app/page"), []*http.Cookie{{Name: "tok", Value: "2", Secure: true}})

	exported, err := GetAllCookies(src)
	if err != nil {
		t.Fatal(err)
	}

	dst := newClientWithJar(t, defaultSessionJar(t))
	if err := AddAllCookies(dst, exported); err != nil {
		t.Fatal(err)
	}

	if c := dst.GetCookies(mustURL("https://a.example/")); len(c) != 1 || c[0].Value != "1" {
		t.Fatalf("a.example cookies after import: %v", c)
	}
	if c := dst.GetCookies(mustURL("https://b.example/app/x")); len(c) != 1 || c[0].Value != "2" {
		t.Fatalf("b.example cookies after import: %v", c)
	}
	if c := dst.GetCookies(mustURL("http://b.example/app/x")); len(c) != 0 {
		t.Fatalf("Secure cookie sent over http after import: %v", c)
	}

	reexported, _ := GetAllCookies(dst)
	if !equal(names(reexported), names(exported)) {
		t.Fatalf("round trip changed cookies:\n%v\n%v", names(exported), names(reexported))
	}
}

func TestAddAllCookiesRequiresDomain(t *testing.T) {
	client := newClientWithJar(t, defaultSessionJar(t))
	if err := AddAllCookies(client, []*http.Cookie{{Name: "x", Value: "1"}}); err == nil {
		t.Fatal("expected error for cookie without domain")
	}
}

func TestDefaultCookiePath(t *testing.T) {
	for in, want := range map[string]string{"": "/", "/": "/", "/a": "/", "/a/": "/a", "/a/b": "/a", "x": "/"} {
		if got := defaultCookiePath(in); got != want {
			t.Errorf("defaultCookiePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestExportImportRoundTripIPHosts(t *testing.T) {
	for _, base := range []string{"http://127.0.0.1:8080", "http://[::1]:8080"} {
		src := newClientWithJar(t, defaultSessionJar(t))
		src.SetCookies(mustURL(base+"/app/x"), []*http.Cookie{
			{Name: "sid", Value: "abc", Path: "/"},
			{Name: "pref", Value: "dark", Path: "/app", MaxAge: 3600},
		})

		exported, err := GetAllCookies(src)
		if err != nil {
			t.Fatal(err)
		}
		if len(exported) != 2 {
			t.Fatalf("%s: exported %v, want 2 cookies", base, names(exported))
		}

		dst := newClientWithJar(t, defaultSessionJar(t))
		if err := AddAllCookies(dst, exported); err != nil {
			t.Fatal(err)
		}
		if c := dst.GetCookies(mustURL(base + "/app/y")); len(c) != 2 {
			t.Fatalf("%s: after import got %v, want sid and pref", base, c)
		}
		reexported, _ := GetAllCookies(dst)
		if !equal(names(reexported), names(exported)) {
			t.Fatalf("%s: round trip changed cookies:\n%v\n%v", base, names(exported), names(reexported))
		}
	}
}
