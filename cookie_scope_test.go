package tls_client

import (
	"net/url"
	"testing"

	http "github.com/bogdanfinn/fhttp"
)

func TestCookieSiblingScopes(t *testing.T) {
	a, _ := url.Parse("https://a.example.org:8443/path/page")
	b, _ := url.Parse("https://b.example.org/path/page")
	for _, skip := range []bool{false, true} {
		jar := NewCookieJar()
		if skip {
			jar = NewCookieJar(WithSkipExisting())
		}
		jar.SetCookies(a, []*http.Cookie{{Name: "counter", Value: "one"}})
		jar.SetCookies(b, []*http.Cookie{{Name: "counter", Value: "two"}})
		jar.SetCookies(a, []*http.Cookie{{Name: "counter", Value: "three", Path: "/path"}})
		want := "three"
		if skip {
			want = "one"
		}
		for u, v := range map[*url.URL]string{a: want, b: "two"} {
			if got := jar.Cookies(u); len(got) != 1 || got[0].Value != v {
				t.Fatalf("skip=%v host=%s got %v, want %s", skip, u.Host, got, v)
			}
		}
		if len(jar.GetAllCookies()) != 2 {
			t.Fatal("missing host in cookie export")
		}
	}
}

func TestCookieSameNameDifferentPaths(t *testing.T) {
	u, _ := url.Parse("https://shop.example.org/store/item")
	jar := NewCookieJar()
	jar.SetCookies(u, []*http.Cookie{
		{Name: "id", Value: "same", Path: "/"},
		{Name: "id", Value: "same", Path: "/store", HttpOnly: true},
	})
	if got := jar.Cookies(u); len(got) != 2 || !got[0].HttpOnly || got[1].HttpOnly {
		t.Fatalf("incorrect cookie metadata: %v", got)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "id", Path: "/store", MaxAge: -1}})
	if got := jar.Cookies(u); len(got) != 1 || got[0].Path != "/" {
		t.Fatalf("unexpected cookies after deletion: %v", got)
	}
}
