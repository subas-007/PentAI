package llm

import (
	"errors"
	"net"
	"net/url"
)

// ParseEndpoint checks a provider base URL. It allows https, or http to a
// loopback address for a model server on this machine. Credentials in the URL
// are refused, because keys belong in their own setting. Errors never echo the
// URL.
func ParseEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("llm: endpoint is not a valid URL")
	}
	if u.User != nil {
		return nil, errors.New("llm: endpoint must not contain credentials")
	}
	if u.Host == "" {
		return nil, errors.New("llm: endpoint must name a host")
	}
	// A query would be spliced in front of /chat/completions, and a key placed there
	// would show up in any error that prints the URL.
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("llm: endpoint must not contain a query or fragment")
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return u, nil
		}
		return nil, errors.New("llm: plain http is allowed only for a loopback host")
	default:
		return nil, errors.New("llm: endpoint must use https")
	}
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
