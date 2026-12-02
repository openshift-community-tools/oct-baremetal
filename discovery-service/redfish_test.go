package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startCountingConns starts an unstarted test server with TLS and counts its open
// connections.
func startCountingConns(t *testing.T, srv *httptest.Server) *atomic.Int32 {
	t.Helper()
	var open atomic.Int32
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &open
}

func waitNoConns(t *testing.T, open *atomic.Int32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for open.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d connection(s) still open after the call returned", open.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A redirect that stays on the BMC is followed: the same host with the default port
// written out, or the BMC's own name. Another port, scheme or host is refused.
func TestSameHost(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"https://192.0.2.5", "https://192.0.2.5:443/redfish/v1/Systems", true},
		{"https://192.0.2.5:443", "https://192.0.2.5/redfish/v1/Systems", true},
		{"https://BMC1.example.com", "https://bmc1.example.com/redfish/v1", true},
		{"https://[2001:db8::5]", "https://[2001:db8::5]:443/x", true},
		{"https://192.0.2.5", "https://192.0.2.5:8443/x", false},
		{"https://192.0.2.5:443", "http://192.0.2.5:443/x", false},
		{"https://192.0.2.5", "https://192.0.2.6/x", false},
		{"https://192.0.2.5", "https://203.0.113.5/x", false},
	} {
		from, _ := url.Parse(c.from)
		to, _ := url.Parse(c.to)
		if got := sameHost(context.Background(), from, to); got != c.want {
			t.Errorf("%s → %s: %v, want %v", c.from, c.to, got, c.want)
		}
	}
}

// A BMC typed as an IP address that redirects to its own DNS name is followed, and
// gets the credentials again (Go drops them on a redirect to another host name).
func TestDiscoverFollowsARedirectToTheBMCsOwnName(t *testing.T) {
	var hits atomic.Int32
	bmc := bmcHandler("/redfish/v1/Systems/1", &hits)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, _ := net.SplitHostPort(r.Host)
		if host == "127.0.0.1" {
			http.Redirect(w, r, "https://localhost:"+port+r.URL.Path, http.StatusFound)
			return
		}
		bmc(w, r)
	}))
	t.Cleanup(srv.Close)

	code, body := discover(open().handle, strings.TrimPrefix(srv.URL, "https://"), "root")
	if code != 200 || !strings.Contains(body, `"model":"PowerEdge"`) {
		t.Fatalf("%d %s", code, body)
	}
}

// A hostile "BMC" can't make discovery hold unbounded memory or run forever: one
// response is capped at 2 MiB, collections at 64 members, the whole discovery in time.
func TestDiscoverLimitsAHostileBMC(t *testing.T) {
	members := func(path string, n int) map[string]any {
		list := make([]any, n)
		for i := range list {
			list[i] = map[string]any{"@odata.id": path}
		}
		return map[string]any{"Members": list, "Drives": list}
	}
	serve := func(t *testing.T, override func(w http.ResponseWriter, r *http.Request) bool) string {
		var hits atomic.Int32
		bmc := bmcHandler("/redfish/v1/Systems/1", &hits)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !override(w, r) {
				bmc(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "https://")
	}

	t.Run("response over 2 MiB", func(t *testing.T) {
		addr := serve(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/redfish/v1/Systems/1" {
				return false
			}
			json.NewEncoder(w).Encode(map[string]any{"Model": "PowerEdge", "Padding": strings.Repeat("x", 3<<20)})
			return true
		})
		code, body := discover(open().handle, addr, "root")
		if code != http.StatusBadGateway || !strings.Contains(body, "larger than 2 MiB") {
			t.Fatalf("%d %.300s", code, body)
		}
	})

	t.Run("long member lists", func(t *testing.T) {
		var nicHits, driveHits atomic.Int32
		addr := serve(t, func(w http.ResponseWriter, r *http.Request) bool {
			sys := "/redfish/v1/Systems/1"
			switch r.URL.Path {
			case sys + "/EthernetInterfaces":
				json.NewEncoder(w).Encode(members(sys+"/EthernetInterfaces/NIC1", 100))
			case sys + "/EthernetInterfaces/NIC1":
				nicHits.Add(1)
				return false
			case sys + "/Storage":
				json.NewEncoder(w).Encode(members(sys+"/Storage/C1", 100))
			case sys + "/Storage/C1":
				json.NewEncoder(w).Encode(members(sys+"/Storage/C1/D1", 100))
			case sys + "/Storage/C1/D1":
				driveHits.Add(1)
				json.NewEncoder(w).Encode(map[string]any{"Name": "disk", "CapacityBytes": 1e12})
			default:
				return false
			}
			return true
		})
		code, body := discover(open().handle, addr, "root")
		var resp DiscoverResponse
		json.Unmarshal([]byte(body), &resp)
		if code != 200 || len(resp.NICs) != maxMembers || len(resp.Storage) != maxMembers {
			t.Fatalf("%d: %d NICs, %d disks (%.200s)", code, len(resp.NICs), len(resp.Storage), body)
		}
		if nicHits.Load() != maxMembers || driveHits.Load() != maxMembers {
			t.Errorf("fetched %d NICs and %d drives, want %d each", nicHits.Load(), driveHits.Load(), maxMembers)
		}
	})

	t.Run("overall deadline", func(t *testing.T) {
		addr := serve(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/redfish/v1/Systems/1/EthernetInterfaces/") {
				return false
			}
			select { // a BMC that never answers (but within the 30 s request timeout)
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return true
		})
		d := open()
		d.timeout = 300 * time.Millisecond
		start := time.Now()
		code, body := discover(d.handle, addr, "root")
		if code != http.StatusBadGateway || !strings.Contains(body, "ran out of time") {
			t.Fatalf("%d %s", code, body)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("discovery took %v with a %v limit", took, d.timeout)
		}
	})

	t.Run("deadline while reading storage", func(t *testing.T) {
		addr := serve(t, func(w http.ResponseWriter, r *http.Request) bool {
			switch r.URL.Path {
			case "/redfish/v1/Systems/1/Storage":
				json.NewEncoder(w).Encode(members("/redfish/v1/Systems/1/Storage/C1", 2))
			case "/redfish/v1/Systems/1/Storage/C1":
				select { // a storage controller that never answers
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
				}
			default:
				return false
			}
			return true
		})
		d := open()
		d.timeout = 300 * time.Millisecond
		code, body := discover(d.handle, addr, "root")
		var resp DiscoverResponse
		json.Unmarshal([]byte(body), &resp)
		if code != 200 || resp.Model != "PowerEdge" || len(resp.NICs) != 1 || resp.SuggestedBootMac != "aa:bb:cc:dd:ee:ff" || len(resp.Storage) != 0 {
			t.Fatalf("%d %s", code, body)
		}
	})
}

// Slow BMCs need minutes. The answer, also a partial one, must reach the browser
// before the console's route gives up (its haproxy timeout), with time left for the
// permission check, the proxy and writing the answer; and the limit must stay under
// the API server's write timeout.
func TestDiscoverTimeoutFitsTheServer(t *testing.T) {
	const consoleRouteTimeout = 5 * time.Minute
	if discoverTimeout < 4*time.Minute || discoverTimeout > consoleRouteTimeout-30*time.Second || discoverTimeout >= apiWriteTimeout {
		t.Fatalf("discoverTimeout %v: want at least 4m, 30s under the console route's %v and under the API write timeout %v",
			discoverTimeout, consoleRouteTimeout, apiWriteTimeout)
	}
}

// Each discovery has its own HTTP transport; its connections are closed when the
// discovery ends instead of staying open (idle) for good.
func TestDiscoverClosesItsConnections(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(bmcHandler("/redfish/v1/Systems/1", &hits))
	conns := startCountingConns(t, srv)
	if code, body := discover(open().handle, strings.TrimPrefix(srv.URL, "https://"), "root"); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if hits.Load() < 2 {
		t.Fatalf("only %d requests", hits.Load())
	}
	waitNoConns(t, conns)
}
