package goauth

import (
	"fmt"
	"net"
)

// ProxyConfig describes the reverse proxies in front of the API. It decides
// the client IP that rate limits are charged to and that sessions and audit
// events record, and lets the CSRF origin check read a trusted proxy's
// forwarded headers. It applies only in TransportBrowser.
type ProxyConfig struct {
	// TrustedIPs lists the proxy addresses or CIDRs allowed to supply
	// IPAddressHeader. Empty trusts no forwarding header: the client IP is
	// the connection's peer address.
	TrustedIPs []string

	// IPAddressHeader names the header a trusted proxy writes the client IP
	// into, such as "X-Forwarded-For", "X-Real-IP" or "CF-Connecting-IP".
	// It requires TrustedIPs.
	IPAddressHeader string
}

// WithProxy configures the reverse proxies in front of the API. Each call
// replaces the previous one, and the slice is copied.
func WithProxy(cfg ProxyConfig) Option {
	return Option{func(c *Config) {
		c.proxy = ProxyConfig{
			TrustedIPs:      append([]string(nil), cfg.TrustedIPs...),
			IPAddressHeader: cfg.IPAddressHeader,
		}
	}}
}

// validateProxy checks the proxy settings whenever HTTP is served, whether
// or not go-auth's own rate limiting is on: sessions, audit events and the
// CSRF origin check depend on them too.
func (c *Config) validateProxy() []error {
	if !c.browserEnabled() {
		return nil
	}
	var errs []error
	for index, ip := range c.proxy.TrustedIPs {
		if net.ParseIP(ip) == nil {
			if _, _, err := net.ParseCIDR(ip); err != nil {
				errs = append(errs, configIssue(fmt.Sprintf("Proxy.TrustedIPs[%d]", index), ConfigInvalid,
					"is not a valid IP address or CIDR"))
			}
		}
	}
	if c.proxy.IPAddressHeader != "" && len(c.proxy.TrustedIPs) == 0 {
		errs = append(errs, configIssue("Proxy.IPAddressHeader", ConfigDependency,
			"requires Proxy.TrustedIPs; the header is read only from a trusted proxy, "+
				"so without one it is ignored and every client is seen at the proxy's address"))
	}
	return errs
}
