package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

// testDiscoverer refuses only the built-in ranges (no cluster config).
func testDiscoverer() *discoverer {
	return &discoverer{guard: func(context.Context) *addrGuard { return &addrGuard{blocked: builtinBlocked} }}
}

// M-BM-2: what the guard refuses and what stays allowed.
func TestGuardRefusesClusterAndLinkLocalAddresses(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	t.Setenv("KUBERNETES_SERVICE_HOST", "172.30.0.1")
	g := clusterGuard(NewK8sClient(f.client()))(context.Background())
	if d := f.deniedCalls(); len(d) != 0 {
		t.Fatalf("the guard's reads are not in rbac.yaml: %v", d)
	}
	for addr, want := range map[string]bool{
		"127.0.0.1":        false, // loopback
		"::1":              false,
		"::ffff:127.0.0.1": false, // IPv4-mapped loopback
		"0.0.0.0":          false,
		"169.254.169.254":  false, // cloud metadata
		"169.254.10.20":    false, // link-local
		"fe80::1":          false,
		"fd00:ec2::254":    false,
		"10.128.4.17":      false, // pod network (cluster Network config)
		"10.131.255.1":     false,
		"fd01::5":          false,
		"172.30.0.1":       false, // service network / KUBERNETES_SERVICE_HOST
		"172.30.140.9":     false,
		"192.0.2.10":       false, // apiServerURL
		"192.0.2.11":       false, // apiServerInternalURI
		"10.0.0.5":         true,  // RFC 1918 lab networks, where BMCs live
		"10.132.0.1":       true,  // just outside the pod network
		"172.16.5.5":       true,
		"172.31.0.9":       true,
		"192.168.1.10":     true,
		"192.0.2.12":       true,
		"203.0.113.7":      true,
		"2001:db8::10":     true,
	} {
		if got := g.allows(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: allowed=%v, want %v", addr, got, want)
		}
	}
}

func TestGuardFallsBackToOpenShiftDefaults(t *testing.T) {
	f := newFakeCluster(t) // no Network or Infrastructure objects
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	g := clusterGuard(NewK8sClient(f.client()))(context.Background())
	for addr, want := range map[string]bool{"10.128.0.9": false, "172.30.5.5": false, "169.254.169.254": false, "10.0.0.5": true} {
		if got := g.allows(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: allowed=%v, want %v", addr, got, want)
		}
	}
}

// fakeBMC is a minimal Redfish service (one system, one NIC).
func fakeBMC(t *testing.T, systemPath string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(bmcHandler(systemPath, &hits))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func bmcHandler(systemPath string, hits *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if u, p, _ := r.BasicAuth(); u != "root" || p != "calvin" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/redfish/v1/Systems":
			json.NewEncoder(w).Encode(map[string]any{"Members": []any{map[string]any{"@odata.id": systemPath}}})
		case "/redfish/v1/Systems/1":
			json.NewEncoder(w).Encode(map[string]any{"Manufacturer": "Dell Inc.", "Model": "PowerEdge", "SerialNumber": "ABC12345"})
		case "/redfish/v1/Systems/1/EthernetInterfaces":
			json.NewEncoder(w).Encode(map[string]any{"Members": []any{map[string]any{"@odata.id": "/redfish/v1/Systems/1/EthernetInterfaces/NIC1"}}})
		case "/redfish/v1/Systems/1/EthernetInterfaces/NIC1":
			json.NewEncoder(w).Encode(map[string]any{"Id": "NIC1", "MACAddress": "aa:bb:cc:dd:ee:ff", "LinkStatus": "LinkUp"})
		case "/redfish/v1/Systems/2":
			w.WriteHeader(500)
		default:
			w.WriteHeader(404)
		}
	}
}

func discover(h http.HandlerFunc, addr, user string) (int, string) {
	body := fmt.Sprintf(`{"bmcAddress":%q,"username":%q,"password":"calvin","namespace":"team-a"}`, addr, user)
	r := httptest.NewRequest("POST", "/api/v1/discover", strings.NewReader(body))
	w := httptest.NewRecorder()
	h(w, r)
	return w.Code, w.Body.String()
}

// open lets the tests reach their servers on loopback; everything else as shipped.
func open() *discoverer {
	return &discoverer{guard: func(context.Context) *addrGuard { return &addrGuard{} }}
}

func TestDiscoverWorksWithARedfishBMC(t *testing.T) {
	bmc, _ := fakeBMC(t, "/redfish/v1/Systems/1")
	code, body := discover(open().handle, strings.TrimPrefix(bmc.URL, "https://"), "root")
	if code != 200 || !strings.Contains(body, `"model":"PowerEdge"`) || !strings.Contains(body, `"suggestedBootMac":"aa:bb:cc:dd:ee:ff"`) || !strings.Contains(body, "/redfish/v1/Systems/1") {
		t.Fatalf("%d %s", code, body)
	}
}

// M-BM-2: every way of not reaching a Redfish service gets the same answer.
func TestDiscoverErrorsDoNotMapTheNetwork(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := ln.Addr().String()
	ln.Close()
	plainHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer plainHTTP.Close()
	notRedfish := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer notRedfish.Close()
	garbage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }))
	defer garbage.Close()
	elsewhere, elsewhereHits := fakeBMC(t, "/redfish/v1/Systems/1")
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirect.Close()

	for name, addr := range map[string]string{
		"closed port":           closedPort,
		"plain HTTP":            strings.TrimPrefix(plainHTTP.URL, "http://"),
		"TLS, not Redfish":      strings.TrimPrefix(notRedfish.URL, "https://"),
		"TLS, not JSON":         strings.TrimPrefix(garbage.URL, "https://"),
		"redirect to elsewhere": strings.TrimPrefix(redirect.URL, "https://"),
	} {
		code, body := discover(open().handle, addr, "root")
		if code != http.StatusBadGateway || !strings.Contains(body, msgUnreachable) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if elsewhereHits.Load() != 0 {
		t.Error("the redirect to another host was followed")
	}

	// Wrong credentials stay recognisable; so do errors from a proven Redfish service.
	bmc, _ := fakeBMC(t, "/redfish/v1/Systems/2")
	addr := strings.TrimPrefix(bmc.URL, "https://")
	if code, body := discover(open().handle, addr, "admin"); code != http.StatusBadGateway || !strings.Contains(body, "rejected the username or password") {
		t.Errorf("wrong password: %d %s", code, body)
	}
	if code, body := discover(open().handle, addr, "root"); !strings.Contains(body, "the BMC answered, but discovery failed: fetching system info: unexpected status 500") {
		t.Errorf("BMC error: %d %s", code, body)
	}

	// A system path from the BMC can't point the next request at another host.
	other, otherHits := fakeBMC(t, "/redfish/v1/Systems/1")
	trick, _ := fakeBMC(t, "@"+strings.TrimPrefix(other.URL, "https://")+"/redfish/v1/Systems/1")
	if _, body := discover(open().handle, strings.TrimPrefix(trick.URL, "https://"), "root"); !strings.Contains(body, "unexpected Redfish path") || otherHits.Load() != 0 {
		t.Errorf("path to another host: %s (hits %d)", body, otherHits.Load())
	}
}

// M-BM-2: addresses inside the cluster are refused; a literal one with a clear answer,
// a host name that resolves there with the "unreachable" answer, before any request.
func TestDiscoverRefusesInternalAddresses(t *testing.T) {
	bmc, hits := fakeBMC(t, "/redfish/v1/Systems/1")
	port := bmc.URL[strings.LastIndex(bmc.URL, ":")+1:]
	d := testDiscoverer()
	for _, addr := range []string{"127.0.0.1:" + port, "169.254.169.254", "[::1]:" + port, "[fe80::1%25eth0]:443"} {
		if code, body := discover(d.handle, addr, "root"); code != http.StatusBadRequest || !strings.Contains(body, "inside the cluster") {
			t.Errorf("%s: %d %s", addr, code, body)
		}
	}
	if code, body := discover(d.handle, "localhost:"+port, "root"); code != http.StatusBadGateway || !strings.Contains(body, msgUnreachable) {
		t.Errorf("localhost: %d %s", code, body)
	}
	if hits.Load() != 0 {
		t.Errorf("the BMC on loopback was contacted %d times", hits.Load())
	}
}
