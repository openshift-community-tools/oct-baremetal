package main

// Discovery makes this backend open an HTTPS connection to an address the caller
// types. The guard keeps that from reaching into the cluster: every connection the
// Redfish client opens is checked with the address it actually connects to (after
// DNS resolution, and on redirects). Refused: loopback, link-local (169.254.0.0/16
// with the cloud metadata address, fe80::/10), the cluster's pod and service
// networks, and the API server. Private lab networks (RFC 1918), where BMCs usually
// live, stay allowed.

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"syscall"
	"time"
)

var errBlockedAddress = errors.New("address is loopback, link-local or inside the cluster")

// Always refused, whatever the cluster config says.
var builtinBlocked = mustPrefixes(
	"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", // this host, loopback, link-local (metadata), multicast
	"::/128", "::1/128", "fe80::/10", "ff00::/8", // unspecified, loopback, link-local, multicast
	"fd00:ec2::254/128", // the IPv6 cloud metadata address (not link-local)
)

// OpenShift's default pod and service networks, used when the cluster Network
// config can't be read.
var defaultClusterNetworks = mustPrefixes("10.128.0.0/14", "172.30.0.0/16")

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

type addrGuard struct {
	blocked []netip.Prefix
}

func (g *addrGuard) allows(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return false
	}
	for _, p := range g.blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// control runs for every connection the dialer opens, with the resolved address.
func (g *addrGuard) control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if !g.allows(a) {
		return errBlockedAddress
	}
	return nil
}

// bmcHost returns the address when the caller typed a literal IP (else invalid).
func bmcHost(bmcAddress string) netip.Addr {
	u, err := url.Parse("https://" + bmcAddress)
	if err != nil {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return netip.Addr{}
	}
	return a
}

// clusterGuard builds the guard for one discovery from the live cluster config, so a
// changed cluster network is picked up without a restart.
func clusterGuard(k8s *K8sClient) func(context.Context) *addrGuard {
	return func(ctx context.Context) *addrGuard {
		blocked := append([]netip.Prefix{}, builtinBlocked...)
		blocked = append(blocked, clusterNetworks(k8s)...)
		blocked = append(blocked, apiServerAddrs(ctx, k8s)...)
		return &addrGuard{blocked: blocked}
	}
}

// clusterNetworks reads the pod (clusterNetwork) and service networks from the
// cluster Network config (config.openshift.io/v1 Network "cluster"): status, else
// spec, else OpenShift's defaults.
func clusterNetworks(k8s *K8sClient) []netip.Prefix {
	obj, err := k8s.Get("/apis/config.openshift.io/v1/networks/cluster")
	var out []netip.Prefix
	add := func(s interface{}) {
		if c, _ := s.(string); c != "" {
			if p, err := netip.ParsePrefix(c); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	for _, section := range []string{"status", "spec"} {
		if err != nil || len(out) > 0 {
			break
		}
		m, _ := obj[section].(map[string]interface{})
		cn, _ := m["clusterNetwork"].([]interface{})
		for _, e := range cn {
			entry, _ := e.(map[string]interface{})
			add(entry["cidr"])
		}
		sn, _ := m["serviceNetwork"].([]interface{})
		for _, s := range sn {
			add(s)
		}
	}
	if len(out) == 0 {
		log.Printf("[DISCOVER] Could not read the cluster networks (%v); refusing OpenShift's default pod and service networks", err)
		return defaultClusterNetworks
	}
	return out
}

// apiServerAddrs: the API server as this pod reaches it (KUBERNETES_SERVICE_HOST)
// and the cluster's API addresses (Infrastructure "cluster": apiServerURL and
// apiServerInternalURI, resolved).
func apiServerAddrs(ctx context.Context, k8s *K8sClient) []netip.Prefix {
	var out []netip.Prefix
	add := func(a netip.Addr) {
		a = a.Unmap().WithZone("")
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if a, err := netip.ParseAddr(os.Getenv("KUBERNETES_SERVICE_HOST")); err == nil {
		add(a)
	}
	infra, err := k8s.Get("/apis/config.openshift.io/v1/infrastructures/cluster")
	if err != nil {
		log.Printf("[DISCOVER] Could not read the cluster API addresses: %v", err)
		return out
	}
	status, _ := infra["status"].(map[string]interface{})
	for _, key := range []string{"apiServerURL", "apiServerInternalURI"} {
		s, _ := status[key].(string)
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			continue
		}
		if a, err := netip.ParseAddr(u.Hostname()); err == nil {
			add(a)
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(lctx, "ip", u.Hostname())
		cancel()
		if err != nil {
			log.Printf("[DISCOVER] Could not resolve the API host %s: %v", u.Hostname(), err)
		}
		for _, a := range addrs {
			add(a)
		}
	}
	return out
}
