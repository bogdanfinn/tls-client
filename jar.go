package tls_client

import (
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/cookiejar"
)

type CookieJarOption func(config *cookieJarConfig)

type cookieJarConfig struct {
	logger            Logger
	skipExisting      bool
	debug             bool
	allowEmptyCookies bool
}

func WithSkipExisting() CookieJarOption {
	return func(config *cookieJarConfig) {
		config.skipExisting = true
	}
}

func WithAllowEmptyCookies() CookieJarOption {
	return func(config *cookieJarConfig) {
		config.allowEmptyCookies = true
	}
}

func WithDebugLogger() CookieJarOption {
	return func(config *cookieJarConfig) {
		config.debug = true
	}
}

func WithLogger(logger Logger) CookieJarOption {
	return func(config *cookieJarConfig) {
		config.logger = logger
	}
}

type CookieJar interface {
	http.CookieJar
	GetAllCookies() map[string][]*http.Cookie
}

type cookieJar struct {
	jar        *cookiejar.Jar
	config     *cookieJarConfig
	allCookies map[cookieKey]storedCookie
	sync.RWMutex
}

func NewCookieJar(options ...CookieJarOption) CookieJar {
	realJar, _ := cookiejar.New(nil)

	config := &cookieJarConfig{}

	for _, opt := range options {
		opt(config)
	}

	if config.logger == nil {
		config.logger = NewNoopLogger()
	}

	if config.debug {
		config.logger = NewDebugLogger(config.logger)
	}

	c := &cookieJar{
		jar:        realJar,
		config:     config,
		allCookies: make(map[cookieKey]storedCookie),
	}

	return c
}

// Match the standard jar's identity while retaining attributes such as
// SameSite and MaxAge that are omitted from its request cookies.
type cookieKey struct {
	domain, path, name string
}

type storedCookie struct {
	cookie  http.Cookie
	expires time.Time
}

func (s storedCookie) expired(now time.Time) bool {
	return !s.expires.IsZero() && !s.expires.After(now)
}

func (jar *cookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if u.Scheme != "http" && u.Scheme != "https" {
		return
	}
	jar.Lock()
	defer jar.Unlock()

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	defaultPath := "/"
	if i := strings.LastIndexByte(u.Path, '/'); i > 0 && strings.HasPrefix(u.Path, "/") {
		defaultPath = u.Path[:i]
	}
	now := time.Now()
	var accepted []*http.Cookie
	for _, c := range cookies {
		domain := host
		if c.Domain != "" {
			domain = strings.ToLower(strings.TrimPrefix(c.Domain, "."))
			if net.ParseIP(host) != nil || domain == "" || strings.HasPrefix(domain, ".") ||
				strings.HasSuffix(domain, ".") || (host != domain && !strings.HasSuffix(host, "."+domain)) {
				continue
			}
		}
		path := c.Path
		if !strings.HasPrefix(path, "/") {
			path = defaultPath
		}
		key := cookieKey{domain, path, c.Name}
		if old, ok := jar.allCookies[key]; jar.config.skipExisting && ok && !old.expired(now) {
			jar.config.logger.Debug("cookie %s is already in jar, skipping", c.Name)
			continue
		}
		entry := storedCookie{cookie: *c, expires: c.Expires}
		if c.MaxAge > 0 {
			entry.expires = now.Add(time.Duration(c.MaxAge) * time.Second)
		}
		if c.MaxAge < 0 || entry.expired(now) {
			delete(jar.allCookies, key)
		} else if c.Value == "" && !jar.config.allowEmptyCookies {
			jar.config.logger.Debug("cookie %s is empty and will be filtered out", c.Name)
			continue
		} else {
			jar.allCookies[key] = entry
		}
		accepted = append(accepted, c)
	}
	jar.jar.SetCookies(u, accepted)
}

func (jar *cookieJar) Cookies(u *url.URL) []*http.Cookie {
	jar.RLock()
	defer jar.RUnlock()

	// Let fhttp select matching entries in request order, including cookies
	// with identical names or values but different domains and paths.
	selected := jar.jar.Cookies(u)
	for i, c := range selected {
		if entry, ok := jar.allCookies[cookieKey{c.Domain, c.Path, c.Name}]; ok {
			cookie := entry.cookie
			selected[i] = &cookie
		}
	}
	return selected
}

func (jar *cookieJar) GetAllCookies() map[string][]*http.Cookie {
	jar.Lock()
	defer jar.Unlock()

	now := time.Now()
	result := make(map[string][]*http.Cookie)
	for key, entry := range jar.allCookies {
		if entry.expired(now) {
			delete(jar.allCookies, key)
			continue
		}
		cookie := entry.cookie
		result[key.domain] = append(result[key.domain], &cookie)
	}
	return result
}
