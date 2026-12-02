package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// The BMC address is caller-supplied, and so are its answers: limits per discovery.
const (
	maxRedfishBody = 2 << 20 // one response
	maxMembers     = 64      // members read from one collection (NICs, storage, drives)
	// discoverTimeout bounds one discovery; slow BMCs need minutes. The browser reaches
	// this service through the console's route, which gives up after 5 minutes
	// (haproxy.router.openshift.io/timeout), so the answer, also a partial one, must be
	// written well before that. It also stays under the API server's WriteTimeout
	// (apiWriteTimeout).
	discoverTimeout = 4*time.Minute + 30*time.Second
)

// errBMCAuth: the address answered 401 to the Redfish credentials.
var errBMCAuth = errors.New("authentication failed (401): check username and password")

// connError is a failure to connect to or read from the address (refused, timeout,
// TLS, blocked by the guard, redirect elsewhere). Callers never show its detail.
type connError struct{ err error }

func (e *connError) Error() string { return e.err.Error() }
func (e *connError) Unwrap() error { return e.err }

// bmcDataError is a failure after the address proved to be a Redfish service (it
// returned a Systems collection): its detail is shown to help with BMC quirks.
type bmcDataError struct{ err error }

func (e *bmcDataError) Error() string { return e.err.Error() }
func (e *bmcDataError) Unwrap() error { return e.err }

// answered marks an error from a call made after the Systems collection was read,
// unless it is a connection failure or an authentication error.
func answered(err error) error {
	var ce *connError
	if err == nil || errors.As(err, &ce) || errors.Is(err, errBMCAuth) {
		return err
	}
	return &bmcDataError{err: err}
}

type RedfishClient struct {
	baseURL  string
	username string
	password string
	http     *http.Client
}

// NewRedfishClient: every connection goes through guard (nil: no checks), also after
// DNS resolution and redirects; redirects may not leave the BMC's host (sameHost).
// Close it after the discovery.
func NewRedfishClient(baseURL, username, password string, guard *addrGuard) *RedfishClient {
	baseURL = strings.TrimRight(baseURL, "/")
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if guard != nil {
		dialer.Control = guard.control
	}
	return &RedfishClient{
		baseURL:  baseURL,
		username: username,
		password: password,
		http: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				DialContext:         dialer.DialContext,
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // BMCs use self-signed certificates
				TLSHandshakeTimeout: 10 * time.Second,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if !sameHost(req.Context(), via[0].URL, req.URL) {
					return fmt.Errorf("redirect to another host refused")
				}
				// Go drops the credentials on a redirect to another host name (for example
				// from the BMC's address to its DNS name). It is the same BMC: send them.
				req.SetBasicAuth(username, password)
				return nil
			},
		},
	}
}

// Close closes the connections the discovery kept open for reuse.
func (c *RedfishClient) Close() { c.http.CloseIdleConnections() }

// sameHost reports whether a redirect stays on the BMC: HTTPS on the same port (443
// when omitted) of the same host, by name or by address (a BMC at an IP address
// redirecting to its DNS name). The guard still checks the address actually dialed.
func sameHost(ctx context.Context, from, to *url.URL) bool {
	if to.Scheme != "https" || effectivePort(from) != effectivePort(to) {
		return false
	}
	if strings.EqualFold(from.Hostname(), to.Hostname()) {
		return true
	}
	a, b := hostAddrs(ctx, from.Hostname()), hostAddrs(ctx, to.Hostname())
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

// hostAddrs: the address of a literal IP, else what the name resolves to.
func hostAddrs(ctx context.Context, host string) []netip.Addr {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs
}

// firstMembers: at most maxMembers of a collection's members.
func firstMembers[T any](members []T) []T {
	if len(members) > maxMembers {
		return members[:maxMembers]
	}
	return members
}

func (c *RedfishClient) get(ctx context.Context, path string) ([]byte, error) {
	// Paths come from the BMC's own answers (@odata.id). Only absolute paths on the
	// same host: "//host/..." or a URL could point the next request elsewhere.
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return nil, fmt.Errorf("unexpected Redfish path %q", path)
	}
	url := c.baseURL + path
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, &connError{fmt.Errorf("creating request: %w", err)}
	}
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &connError{fmt.Errorf("connecting to BMC at %s: %w", c.baseURL, err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errBMCAuth
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d from %s", resp.StatusCode, path)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRedfishBody+1))
	if err != nil {
		return nil, &connError{fmt.Errorf("reading response: %w", err)}
	}
	if len(body) > maxRedfishBody {
		return nil, fmt.Errorf("response from %s is larger than %d MiB", path, maxRedfishBody>>20)
	}
	return body, nil
}

// Discover queries the BMC and returns aggregated system information
// along with the resolved system path (e.g. /redfish/v1/Systems/System.Embedded.1).
// ctx bounds the whole discovery.
func (c *RedfishClient) Discover(ctx context.Context) (*DiscoverResponse, string, error) {
	// Errors before a valid Systems collection say only "unreachable" or "wrong
	// credentials" to the caller (see discoverErrorMessage).
	systemPath, err := c.resolveSystemPath(ctx)
	if err != nil {
		return nil, "", err
	}

	sysInfo, bootMode, err := c.fetchSystemInfo(ctx, systemPath)
	if err != nil {
		return nil, "", answered(err)
	}

	nics, err := c.fetchNICs(ctx, systemPath)
	if err != nil {
		return nil, "", answered(fmt.Errorf("fetching NICs: %w", err))
	}
	// NIC details that fail are skipped; after the deadline they all fail, and a
	// partial NIC list (the boot MAC is picked from it) is not an answer.
	if ctx.Err() != nil {
		return nil, "", answered(fmt.Errorf("discovery ran out of time (%w)", ctx.Err()))
	}

	// Storage is informational: when the time runs out while it is read, the answer
	// has the disks found so far.
	storage := c.fetchStorage(ctx, systemPath)
	if ctx.Err() != nil {
		log.Printf("[DISCOVER] Time limit reached while reading storage; returning the %d disk(s) found so far", len(storage))
	}
	suggestedMAC := pickBootMAC(nics)
	suggestedName := buildSuggestedName(sysInfo)

	return &DiscoverResponse{
		Model:            sysInfo.Model,
		Manufacturer:     sysInfo.Manufacturer,
		SerialNumber:     sysInfo.SerialNumber,
		CpuModel:         sysInfo.ProcessorModel,
		CpuCores:         sysInfo.ProcessorCount,
		RamGb:            sysInfo.TotalMemoryGiB,
		NICs:             nics,
		Storage:          storage,
		SuggestedName:    suggestedName,
		SuggestedBootMac: suggestedMAC,
		BootMode:         bootMode,
	}, systemPath, nil
}

// resolveSystemPath queries /redfish/v1/Systems to find the first system member.
func (c *RedfishClient) resolveSystemPath(ctx context.Context) (string, error) {
	body, err := c.get(ctx, "/redfish/v1/Systems")
	if err != nil {
		return "", fmt.Errorf("querying systems collection: %w", err)
	}

	var collection struct {
		Members []struct {
			ODataID string `json:"@odata.id"`
		} `json:"Members"`
	}
	if err := json.Unmarshal(body, &collection); err != nil {
		return "", fmt.Errorf("parsing systems collection: %w", err)
	}
	if len(collection.Members) == 0 {
		return "", fmt.Errorf("no systems found in Redfish collection")
	}

	return collection.Members[0].ODataID, nil
}

func (c *RedfishClient) fetchSystemInfo(ctx context.Context, systemPath string) (*SystemInfo, string, error) {
	body, err := c.get(ctx, systemPath)
	if err != nil {
		return nil, "", fmt.Errorf("fetching system info: %w", err)
	}

	var sys struct {
		Manufacturer string `json:"Manufacturer"`
		Model        string `json:"Model"`
		SerialNumber string `json:"SerialNumber"`
		UUID         string `json:"UUID"`
		BIOSVersion  string `json:"BiosVersion"`
		Boot         struct {
			BootSourceOverrideMode string `json:"BootSourceOverrideMode"`
		} `json:"Boot"`
		MemorySummary struct {
			TotalSystemMemoryGiB float64 `json:"TotalSystemMemoryGiB"`
		} `json:"MemorySummary"`
		ProcessorSummary struct {
			Count int    `json:"Count"`
			Model string `json:"Model"`
		} `json:"ProcessorSummary"`
	}
	if err := json.Unmarshal(body, &sys); err != nil {
		return nil, "", fmt.Errorf("parsing system info: %w", err)
	}

	bootMode := sys.Boot.BootSourceOverrideMode
	if bootMode == "" {
		bootMode = "Unknown"
	}

	return &SystemInfo{
		Manufacturer:   sys.Manufacturer,
		Model:          sys.Model,
		SerialNumber:   sys.SerialNumber,
		UUID:           sys.UUID,
		BIOSVersion:    sys.BIOSVersion,
		TotalMemoryGiB: int(sys.MemorySummary.TotalSystemMemoryGiB),
		ProcessorCount: sys.ProcessorSummary.Count,
		ProcessorModel: sys.ProcessorSummary.Model,
	}, bootMode, nil
}

func (c *RedfishClient) fetchNICs(ctx context.Context, systemPath string) ([]NIC, error) {
	ethPath := systemPath + "/EthernetInterfaces"
	body, err := c.get(ctx, ethPath)
	if err != nil {
		return nil, err
	}

	var collection struct {
		Members []struct {
			ODataID string `json:"@odata.id"`
		} `json:"Members"`
	}
	if err := json.Unmarshal(body, &collection); err != nil {
		return nil, fmt.Errorf("parsing NIC collection: %w", err)
	}

	var nics []NIC
	for _, member := range firstMembers(collection.Members) {
		nic, err := c.fetchNICDetail(ctx, member.ODataID)
		if err != nil {
			continue
		}
		nics = append(nics, *nic)
	}

	return nics, nil
}

func (c *RedfishClient) fetchNICDetail(ctx context.Context, path string) (*NIC, error) {
	body, err := c.get(ctx, path)
	if err != nil {
		return nil, err
	}

	var eth struct {
		ID         string `json:"Id"`
		Name       string `json:"Name"`
		MACAddress string `json:"MACAddress"`
		SpeedMbps  int    `json:"SpeedMbps"`
		LinkStatus string `json:"LinkStatus"`
		IPv4       []struct {
			Address string `json:"Address"`
		} `json:"IPv4Addresses"`
	}
	if err := json.Unmarshal(body, &eth); err != nil {
		return nil, fmt.Errorf("parsing NIC detail: %w", err)
	}

	linkState := eth.LinkStatus
	if linkState == "LinkUp" {
		linkState = "Up"
	} else if linkState == "LinkDown" || linkState == "NoLink" {
		linkState = "Down"
	}

	var addrs []string
	for _, a := range eth.IPv4 {
		if a.Address != "" && a.Address != "0.0.0.0" {
			addrs = append(addrs, a.Address)
		}
	}
	if addrs == nil {
		addrs = []string{}
	}

	nicName := eth.ID
	if nicName == "" || nicName == eth.Name {
		nicName = eth.Name
	}

	return &NIC{
		ID:            eth.ID,
		Name:          nicName,
		MACAddress:    eth.MACAddress,
		SpeedMbps:     eth.SpeedMbps,
		LinkState:     linkState,
		IPv4Addresses: addrs,
	}, nil
}

func (c *RedfishClient) fetchStorage(ctx context.Context, systemPath string) []StorageDevice {
	storagePath := systemPath + "/Storage"
	body, err := c.get(ctx, storagePath)
	if err != nil {
		return []StorageDevice{}
	}

	var collection struct {
		Members []struct {
			ODataID string `json:"@odata.id"`
		} `json:"Members"`
	}
	if err := json.Unmarshal(body, &collection); err != nil {
		return []StorageDevice{}
	}

	var devices []StorageDevice
	for _, member := range firstMembers(collection.Members) {
		devices = append(devices, c.fetchStorageController(ctx, member.ODataID)...)
		if len(devices) >= maxMembers {
			devices = devices[:maxMembers]
			break
		}
	}

	if devices == nil {
		return []StorageDevice{}
	}
	return devices
}

func (c *RedfishClient) fetchStorageController(ctx context.Context, path string) []StorageDevice {
	body, err := c.get(ctx, path)
	if err != nil {
		return nil
	}

	var ctrl struct {
		Drives []struct {
			ODataID string `json:"@odata.id"`
		} `json:"Drives"`
	}
	if err := json.Unmarshal(body, &ctrl); err != nil {
		return nil
	}

	var devices []StorageDevice
	for _, driveRef := range firstMembers(ctrl.Drives) {
		dev := c.fetchDrive(ctx, driveRef.ODataID)
		if dev != nil {
			devices = append(devices, *dev)
		}
	}

	return devices
}

func (c *RedfishClient) fetchDrive(ctx context.Context, path string) *StorageDevice {
	body, err := c.get(ctx, path)
	if err != nil {
		return nil
	}

	var drive struct {
		Name             string  `json:"Name"`
		Model            string  `json:"Model"`
		MediaType        string  `json:"MediaType"`
		CapacityBytes    float64 `json:"CapacityBytes"`
		Protocol         string  `json:"Protocol"`
		SerialNumber     string  `json:"SerialNumber"`
		BlockSizeBytes   int     `json:"BlockSizeBytes"`
		RotationSpeedRPM int     `json:"RotationSpeedRPM"`
		Identifiers      []struct {
			DurableName       string `json:"DurableName"`
			DurableNameFormat string `json:"DurableNameFormat"`
		} `json:"Identifiers"`
	}
	if err := json.Unmarshal(body, &drive); err != nil {
		return nil
	}

	sizeGB := int(drive.CapacityBytes / 1_000_000_000)

	mediaType := drive.MediaType
	if mediaType == "" {
		if drive.RotationSpeedRPM > 0 {
			mediaType = "HDD"
		} else {
			mediaType = "SSD"
		}
	}

	name := drive.Name
	if name == "" {
		name = drive.Model
	}

	var wwn string
	for _, id := range drive.Identifiers {
		if id.DurableNameFormat == "NAA" || id.DurableNameFormat == "FC_WWN" || id.DurableNameFormat == "EUI" {
			wwn = id.DurableName
			break
		}
	}

	return &StorageDevice{
		Name:         name,
		SizeGB:       sizeGB,
		MediaType:    mediaType,
		Model:        drive.Model,
		SerialNumber: strings.TrimSpace(drive.SerialNumber),
		WWN:          wwn,
		Protocol:     drive.Protocol,
	}
}

// pickBootMAC selects the suggested boot MAC: first NIC with link Up, or the first NIC.
func pickBootMAC(nics []NIC) string {
	if len(nics) == 0 {
		return ""
	}
	for _, nic := range nics {
		if nic.LinkState == "Up" {
			return nic.MACAddress
		}
	}
	return nics[0].MACAddress
}

func buildSuggestedName(info *SystemInfo) string {
	sanitize := func(s string) string {
		s = strings.ToLower(s)
		var b strings.Builder
		prev := byte('-')
		for i := 0; i < len(s); i++ {
			c := s[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				b.WriteByte(c)
				prev = c
			} else if prev != '-' {
				b.WriteByte('-')
				prev = '-'
			}
		}
		return strings.Trim(b.String(), "-")
	}

	model := sanitize(info.Model)
	serial := sanitize(info.SerialNumber)
	if len(serial) > 8 {
		serial = serial[len(serial)-8:]
	}

	if model == "" {
		model = "host"
	}
	if serial == "" {
		return model
	}
	return model + "-" + serial
}
