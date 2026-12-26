package tls_client_cffi_src

import (
	"errors"
	"net"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	http "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
)

// ErrCookieJarNotListable is returned when a session's cookie jar cannot
// enumerate its cookies, e.g. a session created with withoutCookieJar.
var ErrCookieJarNotListable = errors.New("the cookie jar of this session cannot list its cookies")

type cookieKey struct {
	host   string // host the cookie was set from
	domain string // Domain attribute, "" for host-only cookies
	path   string
	name   string
}

// listingJar wraps an http.CookieJar (the standard RFC 6265 jar the shared
// library uses by default) and remembers every cookie it was given, so all
// cookies of a session can be exported. The wrapped jar stays the source of
// truth: on export each remembered cookie is looked up there again and
// dropped if the jar no longer returns it (expired, deleted, replaced).
type listingJar struct {
	jar  http.CookieJar
	mu   sync.Mutex
	seen map[cookieKey]*http.Cookie
}

func newListingJar(jar http.CookieJar) *listingJar {
	return &listingJar{jar: jar, seen: make(map[cookieKey]*http.Cookie)}
}

func (j *listingJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.jar.SetCookies(u, cookies)

	j.mu.Lock()
	defer j.mu.Unlock()

	host := strings.ToLower(u.Hostname())
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		p := c.Path
		if p == "" || p[0] != '/' {
			p = defaultCookiePath(u.Path)
		}
		key := cookieKey{
			host:   host,
			domain: strings.TrimPrefix(strings.ToLower(c.Domain), "."),
			path:   p,
			name:   c.Name,
		}
		if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(time.Now())) {
			delete(j.seen, key) // a deletion, not a cookie to remember
			continue
		}
		cp := *c
		cp.Path = p
		if c.MaxAge > 0 {
			cp.Expires = time.Now().Add(time.Duration(c.MaxAge) * time.Second)
		}
		j.seen[key] = &cp
	}
}

func (j *listingJar) Cookies(u *url.URL) []*http.Cookie {
	return j.jar.Cookies(u)
}

// AllCookies returns every cookie the wrapped jar still holds, with Domain
// set (to the host for host-only cookies), Path and the attributes the
// cookie was set with.
func (j *listingJar) AllCookies() []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()

	var out []*http.Cookie
	for key, c := range j.seen {
		lookupHost := key.host
		if key.domain != "" {
			lookupHost = key.domain
		}
		// https so Secure cookies are returned too.
		u := &url.URL{Scheme: "https", Host: urlHost(lookupHost), Path: key.path}

		present := false
		for _, live := range j.jar.Cookies(u) {
			if live.Name == c.Name && live.Value == c.Value {
				present = true
				break
			}
		}
		if !present {
			delete(j.seen, key)
			continue
		}

		cp := *c
		if key.domain != "" {
			cp.Domain = key.domain
		} else {
			cp.Domain = key.host
		}
		// MaxAge was turned into Expires when the cookie was stored; a
		// relative MaxAge would be wrong by the time it is read back.
		cp.MaxAge = 0
		out = append(out, &cp)
	}
	return out
}

// defaultCookiePath is the RFC 6265 section 5.1.4 default-path of a request
// path: the directory part, or "/".
func defaultCookiePath(p string) string {
	if p == "" || p[0] != '/' {
		return "/"
	}
	i := strings.LastIndex(p, "/")
	if i == 0 {
		return "/"
	}
	return path.Clean(p[:i])
}

// GetAllCookies returns all cookies held by the client's cookie jar,
// independent of any URL. Each cookie carries its Domain.
func GetAllCookies(client tls_client.HttpClient) ([]*http.Cookie, error) {
	switch jar := client.GetCookieJar().(type) {
	case *listingJar:
		return jar.AllCookies(), nil
	case tls_client.CookieJar:
		now := time.Now()
		var out []*http.Cookie
		for hostKey, cookies := range jar.GetAllCookies() {
			for _, c := range cookies {
				if !c.Expires.IsZero() && c.Expires.Before(now) {
					continue
				}
				cp := *c
				if cp.Domain == "" {
					cp.Domain = hostKey
				}
				out = append(out, &cp)
			}
		}
		return out, nil
	default:
		return nil, ErrCookieJarNotListable
	}
}

// AddAllCookies stores cookies in the client's jar, each under the domain it
// names, so a list from GetAllCookies can be imported into another session
// without one call per URL. Cookies without a Domain are rejected.
func AddAllCookies(client tls_client.HttpClient, cookies []*http.Cookie) error {
	if client.GetCookieJar() == nil {
		return ErrCookieJarNotListable
	}

	for _, c := range cookies {
		if c == nil {
			continue
		}
		domain := strings.TrimPrefix(c.Domain, ".")
		if domain == "" {
			return errors.New("cookie " + c.Name + " has no domain")
		}
		p := c.Path
		if p == "" {
			p = "/"
		}
		cookie := c
		if net.ParseIP(domain) != nil {
			// RFC 6265 jars reject a Domain attribute on an IP host; a cookie
			// for an IP can only be host-only.
			cp := *c
			cp.Domain = ""
			cookie = &cp
		}
		client.SetCookies(&url.URL{Scheme: "https", Host: urlHost(domain), Path: p}, []*http.Cookie{cookie})
	}
	return nil
}

// urlHost returns h in the form url.URL.Host expects. IPv6 literals get
// brackets and a port: the cookie jar only strips the brackets when it
// splits off a port, and cookies ignore ports anyway.
func urlHost(h string) string {
	if strings.Contains(h, ":") {
		return net.JoinHostPort(strings.Trim(h, "[]"), "443")
	}
	return h
}
