package main

// Image cache for Ironic. Cluster-portable: never hardcode a StorageClass,
// network, or other lab-specific value. Use the class chosen at Add
// (image-cache PVC) or a CSI driver match from the live cluster.

import (
	"github.com/openshift-community-tools/oct-storefront/backend-security-kit/auth"
	"github.com/openshift-community-tools/oct-storefront/backend-security-kit/kubeclient"
	"github.com/openshift-community-tools/oct-storefront/backend-security-kit/validate"

	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultCacheDir      = "/data/image-cache"
	defaultOSImagesNS    = "openshift-virtualization-os-images"
	vmExportTTL          = "2h"
	vmExportPollInterval = 3 * time.Second
	vmExportPollTimeout  = 10 * time.Minute
	// A snapshot-backed export also waits for its temporary PVC to be restored.
	snapshotExportPollTimeout = 15 * time.Minute
	leftoverDeleteWait        = 2 * time.Minute

	// RBAC for the image namespaces (deploy/rbac.yaml): the ClusterRole holds the
	// rules, and a RoleBinding in each image namespace grants them to this backend's
	// ServiceAccount (see grantImageAccess).
	serviceAccountName = "discovery-service"
	exportRoleName     = "discovery-service-image-export"
	exportBindingName  = "discovery-service-image-export"
	// The cluster-wide reads (StorageClasses, snapshot classes and contents, ...).
	cacheRoleName = "discovery-service-image-cache"

	// Per DataSource: <prefix><DataSource name>, in the DataSource's namespace.
	tempPVCPrefix   = "bmh-temp-"
	exportPrefix    = "bmh-cache-"
	tempPVCSelector = "app.kubernetes.io/managed-by=oct-baremetal,baremetal-dashboard/temp-pvc=true"
	exportSelector  = "app.kubernetes.io/managed-by=oct-baremetal"
)

type CachePhase string

const (
	CachePhaseQueued      CachePhase = "queued"
	CachePhaseExporting   CachePhase = "exporting"
	CachePhaseDownloading CachePhase = "downloading"
	CachePhaseReady       CachePhase = "ready"
	CachePhaseError       CachePhase = "error"
	// CachePhaseStale: a cached copy whose DataSource now points to another image
	// (a DataImportCron imported a newer one), or that can't be checked. Never stored;
	// status and list report it so the image is prepared again before a deploy.
	CachePhaseStale CachePhase = "stale"
)

// ImageSource is what a DataSource points to: the PVC or VolumeSnapshot in its
// namespace, with the UID so a deleted and re-created object of the same name counts
// as a different image.
type ImageSource struct {
	Kind string `json:"kind"` // "pvc" or "snapshot"
	Name string `json:"name"`
	UID  string `json:"uid"`
}

func (s *ImageSource) matches(o ImageSource) bool { return s != nil && *s == o }

type CachedImage struct {
	Name                string     `json:"name"`
	DataSourceName      string     `json:"dataSourceName"`
	Namespace           string     `json:"namespace"`
	Phase               CachePhase `json:"phase"`
	DownloadURL         string     `json:"downloadUrl,omitempty"`
	ChecksumURL         string     `json:"checksumUrl,omitempty"`
	ExternalURL         string     `json:"externalUrl,omitempty"`
	ExternalChecksumURL string     `json:"externalChecksumUrl,omitempty"`
	SHA256              string     `json:"sha256,omitempty"`
	SizeBytes           int64      `json:"sizeBytes,omitempty"`
	Error               string     `json:"error,omitempty"`
	FileName            string     `json:"fileName"`
	StartedAt           time.Time  `json:"startedAt"`
	// Source is the cache key's last part (with Namespace and DataSourceName): the
	// image this copy was made from.
	Source *ImageSource `json:"source,omitempty"`
}

func (img *CachedImage) inProgress() bool {
	return img.Phase == CachePhaseQueued || img.Phase == CachePhaseExporting || img.Phase == CachePhaseDownloading
}

type ImageCacheManager struct {
	k8s             *K8sClient
	cacheDir        string
	baseURL         string
	externalBaseURL string
	images          map[string]*CachedImage
	mu              sync.RWMutex
	// grantMu serializes the image-export access check and grant, so a prepare doesn't
	// find the RoleBinding a concurrent prepare is creating and take it for an old one.
	grantMu sync.Mutex
	// allowedNamespaces are the namespaces prepare may export images from
	// (IMAGE_NAMESPACES; default openshift-virtualization-os-images).
	allowedNamespaces []string
	// poll is the wait between API polls (VMExport ready, leftovers gone).
	poll time.Duration
}

func NewImageCacheManager(k8s *K8sClient, namespaces []string) *ImageCacheManager {
	cacheDir := os.Getenv("IMAGE_CACHE_DIR")
	if cacheDir == "" {
		cacheDir = defaultCacheDir
	}
	os.MkdirAll(cacheDir, 0755)

	baseURL := os.Getenv("IMAGE_CACHE_BASE_URL")
	if baseURL == "" {
		baseURL = "http://discovery-service.oct-baremetal.svc:8080"
	}

	mgr := &ImageCacheManager{
		k8s:               k8s,
		cacheDir:          cacheDir,
		baseURL:           baseURL,
		images:            make(map[string]*CachedImage),
		allowedNamespaces: namespaces,
		poll:              vmExportPollInterval,
	}

	// Best-effort at startup. Status/prepare/list re-read the Route if this
	// is still empty (the Route may not exist yet when the pod first starts).
	_ = mgr.getExternalBaseURL()

	mgr.scanExistingCache()
	return mgr
}

const routeName = "image-cache"

// podNamespace is this backend's namespace (POD_NAMESPACE; default oct-baremetal).
func podNamespace() string {
	if ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE")); ns != "" {
		return ns
	}
	return "oct-baremetal"
}

// cacheName names a cache entry (status/delete path, file name). The key is the
// namespace plus the DataSource; entries from the default image namespace keep the
// bare DataSource name, so their names and files stay as before. "_" can't occur in
// a namespace or DataSource name, so the names never collide.
func cacheName(ns, dataSource string) string {
	if ns == defaultOSImagesNS {
		return dataSource
	}
	return ns + "_" + dataSource
}

// getExternalBaseURL returns the public image-cache base URL.
// IMAGE_CACHE_EXTERNAL_URL is an override. Otherwise the image-cache Route
// is used; a successful lookup is cached. If the Route was missing at
// process start, each status/prepare/list call retries until it succeeds.
func (m *ImageCacheManager) getExternalBaseURL() string {
	if envURL := os.Getenv("IMAGE_CACHE_EXTERNAL_URL"); envURL != "" {
		trimmed := strings.TrimRight(envURL, "/")
		m.mu.Lock()
		prev := m.externalBaseURL
		m.externalBaseURL = trimmed
		m.mu.Unlock()
		if prev != trimmed {
			log.Printf("[IMAGE-CACHE] Using external URL from env: %s", trimmed)
		}
		return trimmed
	}

	m.mu.RLock()
	cached := m.externalBaseURL
	m.mu.RUnlock()
	if cached != "" {
		return cached
	}

	url := m.lookupRouteURL()
	if url == "" {
		return ""
	}

	m.mu.Lock()
	if m.externalBaseURL == "" {
		m.externalBaseURL = url
	}
	cached = m.externalBaseURL
	m.mu.Unlock()
	return cached
}

// lookupRouteURL reads the image-cache Route from this backend's namespace.
func (m *ImageCacheManager) lookupRouteURL() string {
	if m.k8s == nil {
		return ""
	}
	ns := podNamespace()
	path := fmt.Sprintf("/apis/route.openshift.io/v1/namespaces/%s/routes/%s", ns, routeName)
	route, err := m.k8s.Get(path)
	if err != nil {
		log.Printf("[IMAGE-CACHE] Could not read Route %s/%s: %v — external URLs unavailable", ns, routeName, err)
		return ""
	}
	externalURL := parseRouteExternalURL(route)
	if externalURL == "" {
		log.Printf("[IMAGE-CACHE] Route %s/%s has no host", ns, routeName)
		return ""
	}
	log.Printf("[IMAGE-CACHE] Discovered external URL from Route: %s", externalURL)
	return externalURL
}

func parseRouteExternalURL(route map[string]interface{}) string {
	spec, _ := route["spec"].(map[string]interface{})
	if spec == nil {
		return ""
	}
	host, _ := spec["host"].(string)
	if host == "" {
		return ""
	}
	scheme := "http"
	if tlsSpec, ok := spec["tls"].(map[string]interface{}); ok && tlsSpec != nil {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func applyExternalURLs(img *CachedImage, base string) {
	if img == nil || base == "" {
		return
	}
	fileName := img.FileName
	if fileName == "" && img.Name != "" {
		fileName = img.Name + ".img"
	}
	if fileName == "" {
		return
	}
	base = strings.TrimRight(base, "/")
	img.ExternalURL = fmt.Sprintf("%s/api/v1/image-cache/images/%s", base, fileName)
	img.ExternalChecksumURL = fmt.Sprintf("%s/api/v1/image-cache/images/%s.sha256sum", base, fileName)
}

// cacheMeta is stored next to each image (<file>.json, never served): which
// DataSource and source it was made from, so a restart keeps the cache key. Images
// without it (older releases) count as stale and are prepared again on first use.
type cacheMeta struct {
	Namespace      string       `json:"namespace"`
	DataSourceName string       `json:"dataSourceName"`
	Source         *ImageSource `json:"source"`
}

func metaPath(imgPath string) string { return imgPath + ".json" }

// scanExistingCache rebuilds the in-memory index from files already on the PVC.
func (m *ImageCacheManager) scanExistingCache() {
	entries, err := os.ReadDir(m.cacheDir)
	if err != nil {
		log.Printf("[IMAGE-CACHE] Cannot read cache dir %s: %v", m.cacheDir, err)
		return
	}

	for _, e := range entries {
		// Unfinished downloads from a run that stopped.
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".part") {
			os.Remove(filepath.Join(m.cacheDir, e.Name()))
			continue
		}
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".img") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".img")
		checksumPath := filepath.Join(m.cacheDir, e.Name()+".sha256sum")
		sha256Hash := ""
		if data, err := os.ReadFile(checksumPath); err == nil {
			parts := strings.Fields(string(data))
			if len(parts) > 0 {
				sha256Hash = parts[0]
			}
		} else {
			// No checksum → incomplete download; skip
			continue
		}

		info, _ := e.Info()
		size := int64(0)
		if info != nil {
			size = info.Size()
		}

		img := &CachedImage{
			Name:        name,
			Phase:       CachePhaseReady,
			DownloadURL: fmt.Sprintf("%s/api/v1/image-cache/images/%s", m.baseURL, e.Name()),
			ChecksumURL: fmt.Sprintf("%s/api/v1/image-cache/images/%s.sha256sum", m.baseURL, e.Name()),
			SHA256:      sha256Hash,
			SizeBytes:   size,
			FileName:    e.Name(),
		}
		if data, err := os.ReadFile(metaPath(filepath.Join(m.cacheDir, e.Name()))); err == nil {
			var meta cacheMeta
			if json.Unmarshal(data, &meta) == nil {
				img.Namespace, img.DataSourceName, img.Source = meta.Namespace, meta.DataSourceName, meta.Source
			}
		}
		applyExternalURLs(img, m.externalBaseURL)
		m.images[name] = img
		log.Printf("[IMAGE-CACHE] Restored cached image: %s (%d bytes)", name, size)
	}
	log.Printf("[IMAGE-CACHE] Startup scan: %d cached images", len(m.images))
}

// ── HTTP handlers ───────────────────────────────────────────────────────

// namespaceAllowed: a valid name listed in IMAGE_NAMESPACES. The list is set by the
// cluster admin (default openshift-virtualization-os-images), so platform namespaces
// on it are intended.
func (m *ImageCacheManager) namespaceAllowed(ns string) bool {
	if validate.DNS1123Label(ns) != nil {
		return false
	}
	for _, a := range m.allowedNamespaces {
		if a == ns {
			return true
		}
	}
	return false
}

func (m *ImageCacheManager) handlePrepare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DataSourceName string `json:"dataSourceName"`
		Namespace      string `json:"namespace"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.Printf("[IMAGE-CACHE] ERROR: invalid prepare request — detail: %v", err)
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	if req.DataSourceName == "" {
		log.Printf("[IMAGE-CACHE] ERROR: prepare request missing dataSourceName")
		writeError(w, http.StatusBadRequest, "dataSourceName is required")
		return
	}
	if req.Namespace == "" {
		req.Namespace = defaultOSImagesNS
	}
	// Names end up in file names and API paths; the namespace is limited to the image
	// namespaces this deployment allows (this backend acts there with its own account).
	if err := validate.DNS1123Subdomain(req.DataSourceName); err != nil {
		writeError(w, http.StatusBadRequest, "invalid dataSourceName: "+err.Error())
		return
	}
	if !m.namespaceAllowed(req.Namespace) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("namespace %q is not an image namespace this deployment allows (IMAGE_NAMESPACES)", req.Namespace))
		return
	}

	name := cacheName(req.Namespace, req.DataSourceName)

	// What the DataSource points to now is part of the cache key: when a
	// DataImportCron moves it to a newer image, the cached copy is replaced. A current
	// copy, or a prepare already running, is the answer without the access check: only
	// a new export needs the image-export rules. (Before the grant the DataSource may
	// not be readable yet; it is resolved again after it.)
	base := m.getExternalBaseURL()
	src, err := m.resolveSource(req.Namespace, req.DataSourceName)
	known := &src
	if err != nil {
		known = nil
	}
	m.mu.Lock()
	if hit := m.cachedLocked(name, known, base); hit != nil {
		m.mu.Unlock()
		writeCacheHit(w, *hit)
		return
	}
	m.mu.Unlock()
	if err := m.ensureExportAccess(r.Context(), req.Namespace); err != nil {
		writePrepareError(w, req.Namespace, err)
		return
	}
	if known == nil {
		if src, err = m.resolveSource(req.Namespace, req.DataSourceName); err != nil {
			writePrepareError(w, req.Namespace, err)
			return
		}
	}

	// Check and insert under one lock, so concurrent prepares of the same image join
	// one pipeline instead of starting two.
	m.mu.Lock()
	if hit := m.cachedLocked(name, &src, base); hit != nil {
		m.mu.Unlock()
		writeCacheHit(w, *hit)
		return
	}
	record := &CachedImage{
		Name:           name,
		DataSourceName: req.DataSourceName,
		Namespace:      req.Namespace,
		Phase:          CachePhaseQueued,
		FileName:       name + ".img",
		StartedAt:      time.Now(),
		Source:         &src,
	}
	record.DownloadURL = fmt.Sprintf("%s/api/v1/image-cache/images/%s", m.baseURL, record.FileName)
	record.ChecksumURL = fmt.Sprintf("%s/api/v1/image-cache/images/%s.sha256sum", m.baseURL, record.FileName)
	applyExternalURLs(record, base)
	m.images[name] = record
	out := *record
	m.mu.Unlock()

	log.Printf("[IMAGE-CACHE] Cache miss — preparing DataSource: %s/%s (%s %s)", req.Namespace, req.DataSourceName, src.Kind, src.Name)
	go m.runPipeline(record)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(&out)
}

// cachedLocked returns a copy of the entry a prepare answers with at once (m.mu held):
// one being prepared, or a ready copy of src (nil: src not known). nil if none.
func (m *ImageCacheManager) cachedLocked(name string, src *ImageSource, base string) *CachedImage {
	e := m.images[name]
	if e == nil || !(e.inProgress() || (src != nil && e.Phase == CachePhaseReady && e.Source.matches(*src))) {
		return nil
	}
	applyExternalURLs(e, base)
	out := *e
	return &out
}

func writeCacheHit(w http.ResponseWriter, out CachedImage) {
	log.Printf("[IMAGE-CACHE] Cache hit — name: %s, phase: %s, size: %d bytes, externalUrl: %s", out.Name, out.Phase, out.SizeBytes, out.ExternalURL)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(&out)
}

func writePrepareError(w http.ResponseWriter, ns string, err error) {
	code := http.StatusBadGateway
	if kubeclient.IsStatus(err, http.StatusNotFound) {
		code = http.StatusNotFound
	}
	writeError(w, code, explainAccess(ns, err))
}

// current reports whether a ready entry still matches what its DataSource points to.
// Entries that can't be checked (no stored source, API errors) are not current.
func (m *ImageCacheManager) current(img CachedImage) bool {
	if img.Source == nil || img.DataSourceName == "" {
		return false
	}
	src, err := m.resolveSource(img.Namespace, img.DataSourceName)
	if err != nil {
		log.Printf("[IMAGE-CACHE] Could not check whether %s is current: %v", img.Name, err)
		return false
	}
	return img.Source.matches(src)
}

// withFreshness reports a ready entry that is no longer current as stale.
func (m *ImageCacheManager) withFreshness(img CachedImage) CachedImage {
	if img.Phase == CachePhaseReady && !m.current(img) {
		img.Phase = CachePhaseStale
	}
	return img
}

// exportAccess is what ClusterRole discovery-service-image-export (deploy/rbac.yaml)
// allows, which is what the pipeline does in an image namespace; a test keeps the two
// the same. The VMExport create comes first: OpenShift Virtualization lets every
// ServiceAccount read DataSources, PVCs and VolumeSnapshots in its image namespace
// (Role os-images.kubevirt.io:view), so a read that works says nothing about the grant.
var exportAccess = []kubeclient.ResourceAttributes{
	{Verb: "create", Group: "export.kubevirt.io", Resource: "virtualmachineexports"},
	{Verb: "get", Group: "export.kubevirt.io", Resource: "virtualmachineexports"},
	{Verb: "list", Group: "export.kubevirt.io", Resource: "virtualmachineexports"},
	{Verb: "delete", Group: "export.kubevirt.io", Resource: "virtualmachineexports"},
	{Verb: "get", Resource: "secrets"},
	{Verb: "create", Resource: "persistentvolumeclaims"},
	{Verb: "delete", Resource: "persistentvolumeclaims"},
	{Verb: "get", Resource: "persistentvolumeclaims"},
	{Verb: "list", Resource: "persistentvolumeclaims"},
	{Verb: "get", Group: "cdi.kubevirt.io", Resource: "datasources"},
	{Verb: "get", Group: "snapshot.storage.k8s.io", Resource: "volumesnapshots"},
	{Verb: "list", Resource: "events"},
}

func describeAccess(ra kubeclient.ResourceAttributes) string {
	if ra.Group == "" {
		return ra.Verb + " " + ra.Resource
	}
	return fmt.Sprintf("%s %s (%s)", ra.Verb, ra.Resource, ra.Group)
}

// missingExportAccess returns the first image-export permission this backend lacks in
// ns, or "" when it has them all (the API server answers: SelfSubjectAccessReview).
// partial reports that it may create VirtualMachineExports there (the first rule)
// though it lacks another one: only the RoleBinding gives that, so its ClusterRole is
// missing rules (older than this backend).
func (m *ImageCacheManager) missingExportAccess(ns string) (missing string, partial bool, err error) {
	for i, ra := range exportAccess {
		ra.Namespace = ns
		ok, err := m.k8s.Allowed(ra)
		if err != nil {
			// %v: a failed review is not a missing grant (no hint to grant it).
			return "", false, fmt.Errorf("check this backend's access in namespace %s: %v", ns, err)
		}
		if !ok {
			return describeAccess(ra), i > 0, nil
		}
	}
	return "", false, nil
}

// ensureExportAccess makes sure this backend holds the image-export rules in ns. When
// it lacks one, the RoleBinding that grants them is created with the caller's token
// (grantImageAccess), which works only for someone who may grant them there.
func (m *ImageCacheManager) ensureExportAccess(ctx context.Context, ns string) error {
	m.grantMu.Lock()
	defer m.grantMu.Unlock()
	missing, partial, err := m.missingExportAccess(ns)
	if err != nil || missing == "" {
		return err
	}
	exists, created, err := m.grantImageAccess(ctx, ns, auth.UserToken(ctx))
	if err != nil {
		return err
	}
	if !exists && !partial {
		return fmt.Errorf("this backend has no image-export access in namespace %s yet (it may not %s). %s", ns, missing, grantHint(ns))
	}
	// The API server's RBAC cache picks up a new RoleBinding within moments. A binding
	// that was already there (and right) is in it already: no wait.
	for i := 0; created && i < 10; i++ {
		if missing, _, err = m.missingExportAccess(ns); err != nil || missing == "" {
			return err
		}
		m.wait()
	}
	return fmt.Errorf("this backend has the RoleBinding %s in namespace %s, but it still may not %s there: ClusterRole %s is missing or out of date. Update Bare Metal Hosts from the storefront (or apply discovery-service/deploy/rbac.yaml)",
		exportBindingName, ns, missing, exportRoleName)
}

// grantImageAccess creates the RoleBinding that gives this backend's ServiceAccount
// the image-export rules (ClusterRole discovery-service-image-export, in the bundle)
// in one image namespace. It runs with the caller's own token, so the API server only
// allows it for someone who may create RoleBindings there and holds those
// permissions (for example a cluster admin); nobody gains access through this
// backend. The binding is made here, not in the bundle, because the image namespace
// exists only with OpenShift Virtualization, and a RoleBinding in a missing namespace
// would make the whole install fail. exists reports that the binding exists and grants
// those rules to this backend, created that this call created it. A binding of that
// name that grants something else gets an error that says how to fix it.
func (m *ImageCacheManager) grantImageAccess(ctx context.Context, ns, token string) (exists, created bool, _ error) {
	if token == "" {
		log.Printf("[IMAGE-CACHE] No access to namespace %s and no caller token to grant it", ns)
		return false, false, nil
	}
	labels := map[string]interface{}{
		"app.kubernetes.io/part-of":    "oct-baremetal",
		"app.kubernetes.io/managed-by": "oct-baremetal",
	}
	binding := map[string]interface{}{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]interface{}{"name": exportBindingName, "namespace": ns, "labels": labels},
		"roleRef":    map[string]interface{}{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": exportRoleName},
		"subjects": []interface{}{
			map[string]interface{}{"kind": "ServiceAccount", "name": serviceAccountName, "namespace": podNamespace()},
		},
	}
	path := fmt.Sprintf("/apis/rbac.authorization.k8s.io/v1/namespaces/%s/rolebindings", ns)
	err := m.k8s.CreateAsUser(ctx, token, path, binding)
	switch {
	case err == nil:
		log.Printf("[IMAGE-CACHE] Granted image export access in namespace %s (RoleBinding %s, created with the caller's permissions)", ns, exportBindingName)
		return true, true, nil
	case kubeclient.IsStatus(err, http.StatusConflict):
		if err := m.checkExistingBinding(ctx, ns, token); err != nil {
			return false, false, err
		}
		return true, false, nil
	default:
		log.Printf("[IMAGE-CACHE] Could not grant image export access in namespace %s: %v", ns, err)
		return false, false, nil
	}
}

// checkExistingBinding reads the RoleBinding that already exists (with the caller's
// token: this backend may not read RoleBindings). It must refer to the image-export
// ClusterRole and include this backend's ServiceAccount.
func (m *ImageCacheManager) checkExistingBinding(ctx context.Context, ns, token string) error {
	path := fmt.Sprintf("/apis/rbac.authorization.k8s.io/v1/namespaces/%s/rolebindings/%s", ns, exportBindingName)
	rb, err := m.k8s.GetAsUser(ctx, token, path)
	if err != nil {
		return fmt.Errorf("RoleBinding %s exists in namespace %s, but it could not be read to check it: %w", exportBindingName, ns, err)
	}
	if bindingGrantsExport(rb) {
		return nil
	}
	log.Printf("[IMAGE-CACHE] RoleBinding %s/%s exists but does not grant %s to this backend", ns, exportBindingName, exportRoleName)
	return fmt.Errorf("RoleBinding %s in namespace %s exists but does not grant ClusterRole %s to ServiceAccount %s:%s. Replace it: oc delete rolebinding %s -n %s && oc create rolebinding %s -n %s --clusterrole=%s --serviceaccount=%s:%s",
		exportBindingName, ns, exportRoleName, podNamespace(), serviceAccountName,
		exportBindingName, ns, exportBindingName, ns, exportRoleName, podNamespace(), serviceAccountName)
}

func bindingGrantsExport(rb map[string]interface{}) bool {
	ref, _ := rb["roleRef"].(map[string]interface{})
	if ref["kind"] != "ClusterRole" || ref["name"] != exportRoleName {
		return false
	}
	subjects, _ := rb["subjects"].([]interface{})
	for _, raw := range subjects {
		s, _ := raw.(map[string]interface{})
		if s["kind"] == "ServiceAccount" && s["name"] == serviceAccountName && s["namespace"] == podNamespace() {
			return true
		}
	}
	return false
}

// explainAccess adds what to do when this backend has no access to an image namespace.
func explainAccess(ns string, err error) string {
	if !kubeclient.IsStatus(err, http.StatusForbidden) {
		return err.Error()
	}
	return fmt.Sprintf("%v. This backend has no access to namespace %s yet. %s", err, ns, grantHint(ns))
}

// grantHint says how this backend gets the image-export rules in ns.
func grantHint(ns string) string {
	return fmt.Sprintf("The first prepare by someone who may grant it there (for example a cluster admin) does that automatically; or run: oc create rolebinding %s -n %s --clusterrole=%s --serviceaccount=%s:%s",
		exportBindingName, ns, exportRoleName, podNamespace(), serviceAccountName)
}

func (m *ImageCacheManager) handleStatus(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		log.Printf("[IMAGE-CACHE] ERROR: status request missing name")
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	base := m.getExternalBaseURL()

	m.mu.Lock()
	record, exists := m.images[name]
	var out CachedImage
	if exists {
		applyExternalURLs(record, base)
		out = *record
	}
	m.mu.Unlock()
	if !exists {
		writeError(w, http.StatusNotFound, "image not found: "+name)
		return
	}
	out = m.withFreshness(out)

	if out.DownloadURL != "" && out.ExternalURL == "" {
		log.Printf("[IMAGE-CACHE] WARNING: status for %s has downloadUrl but no externalUrl — Route not discovered yet", name)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(&out)
}

func (m *ImageCacheManager) handleList(w http.ResponseWriter, _ *http.Request) {
	base := m.getExternalBaseURL()

	m.mu.Lock()
	list := make([]*CachedImage, 0, len(m.images))
	for _, img := range m.images {
		applyExternalURLs(img, base)
		cp := *img
		list = append(list, &cp)
	}
	m.mu.Unlock()

	var totalBytes int64
	readyCount := 0
	for i, img := range list {
		fresh := m.withFreshness(*img)
		list[i] = &fresh
		totalBytes += fresh.SizeBytes
		if fresh.Phase == CachePhaseReady {
			readyCount++
		}
	}

	log.Printf("[IMAGE-CACHE] List requested — total: %d, ready: %d, totalSize: %s",
		len(list), readyCount, humanBytes(totalBytes))

	resp := struct {
		Images     []*CachedImage `json:"images"`
		TotalBytes int64          `json:"totalBytes"`
		TotalHuman string         `json:"totalHuman"`
		Count      int            `json:"count"`
	}{
		Images:     list,
		TotalBytes: totalBytes,
		TotalHuman: humanBytes(totalBytes),
		Count:      len(list),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// handleServeFile serves cached image and checksum files over plain HTTP.
// Metal3/Ironic fetches directly from these URLs.
func (m *ImageCacheManager) handleServeFile(w http.ResponseWriter, r *http.Request) {
	filename := r.PathValue("filename")
	if filename == "" {
		log.Printf("[IMAGE-CACHE] ERROR: serve request missing filename — remote: %s", r.RemoteAddr)
		writeError(w, http.StatusBadRequest, "filename is required")
		return
	}

	clean := filepath.Clean(filename)
	// Only finished images and their checksums: not unfinished downloads (.part) or
	// the cache metadata (.json).
	servable := strings.HasSuffix(clean, ".img") || strings.HasSuffix(clean, ".img.sha256sum")
	if !servable || strings.Contains(clean, "/") || strings.Contains(clean, "\\") || strings.HasPrefix(clean, ".") {
		log.Printf("[IMAGE-CACHE] ERROR: invalid filename requested — filename: %s, remote: %s", clean, r.RemoteAddr)
		writeError(w, http.StatusBadRequest, "invalid filename")
		return
	}

	filePath := filepath.Join(m.cacheDir, clean)
	info, err := os.Stat(filePath)
	if os.IsNotExist(err) {
		log.Printf("[IMAGE-CACHE] ERROR: file not found — filename: %s, remote: %s", clean, r.RemoteAddr)
		writeError(w, http.StatusNotFound, "file not found: "+clean)
		return
	}

	log.Printf("[IMAGE-CACHE] Serving file — name: %s, size: %s (%d bytes), remote: %s",
		clean, humanBytes(info.Size()), info.Size(), r.RemoteAddr)

	if strings.HasSuffix(clean, ".sha256sum") {
		w.Header().Set("Content-Type", "text/plain")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", clean))
	}
	http.ServeFile(w, r, filePath)
}

func (m *ImageCacheManager) handleDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		log.Printf("[IMAGE-CACHE] ERROR: delete request missing name")
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	m.mu.Lock()
	record, exists := m.images[name]
	busy := exists && record.inProgress()
	if exists && !busy {
		delete(m.images, name)
	}
	m.mu.Unlock()
	if !exists {
		log.Printf("[IMAGE-CACHE] ERROR: delete requested for unknown image — name: %s", name)
		writeError(w, http.StatusNotFound, "image not found: "+name)
		return
	}
	if busy {
		writeError(w, http.StatusConflict, "image "+name+" is being prepared; delete it when that has finished")
		return
	}

	freedBytes := record.SizeBytes
	imgPath := filepath.Join(m.cacheDir, record.FileName)
	os.Remove(metaPath(imgPath))
	os.Remove(imgPath)
	os.Remove(imgPath + ".sha256sum")

	log.Printf("[IMAGE-CACHE] Deleted cached image — name: %s, freed: %s (%d bytes)", name, humanBytes(freedBytes), freedBytes)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "deleted"})
}

// ── Background caching pipeline ─────────────────────────────────────────

// runPipeline runs one prepare and sets its final phase only after cacheImage has
// returned, which is after its cleanup (VMExport, temporary PVC). Until then the
// entry is in progress, so a retry of the same image joins this run instead of
// sharing or deleting its objects, and a delete is refused.
func (m *ImageCacheManager) runPipeline(record *CachedImage) {
	startTime := time.Now()
	hash, size, err := m.cacheImage(record)
	m.mu.Lock()
	if err != nil {
		record.Phase, record.Error = CachePhaseError, err.Error()
	} else {
		record.Phase, record.SHA256, record.SizeBytes = CachePhaseReady, hash, size
	}
	m.mu.Unlock()

	if err != nil {
		log.Printf("[IMAGE-CACHE] ERROR %s: %v", record.Name, err)
		return
	}
	log.Printf("[IMAGE-CACHE] Image cached — name: %s, size: %s (%d bytes), sha256: %s, duration: %v",
		record.Name, humanBytes(size), size, hash, time.Since(startTime).Round(time.Second))
}

// cacheImage exports the image, downloads it into the cache and cleans up (deferred).
func (m *ImageCacheManager) cacheImage(record *CachedImage) (hash string, size int64, err error) {
	ns, src := record.Namespace, *record.Source

	// 1. The source was resolved by prepare (it is part of the cache key).
	sourcePVC := src.Name
	exportName := exportPrefix + record.DataSourceName
	log.Printf("[IMAGE-CACHE] Preparing %s from %s %s/%s", record.Name, src.Kind, ns, src.Name)

	// 2. If snapshot-backed, create a temporary PVC from the snapshot. Its cleanup is
	// registered before the create, so a PVC that never binds is removed too. It is
	// not waited for here: with a WaitForFirstConsumer StorageClass it binds only once
	// the VMExport's exporter pod (its first consumer) mounts it.
	tempPVC := ""
	if src.Kind == "snapshot" {
		tempPVC = tempPVCPrefix + record.DataSourceName
		// A run that stopped mid-prepare (a restart) leaves its VMExport, whose exporter
		// pod keeps the old temporary PVC from being deleted (and so re-created) until
		// the export's TTL ends. Delete the export first; a missing one is fine.
		m.deleteVMExport(ns, exportName)
		defer func() {
			log.Printf("[IMAGE-CACHE] Cleaning up temp PVC — name: %s, namespace: %s", tempPVC, ns)
			m.deletePVC(ns, tempPVC)
		}()
		log.Printf("[IMAGE-CACHE] Creating temp PVC from snapshot — pvc: %s, snapshot: %s, namespace: %s", tempPVC, src.Name, ns)
		if err := m.createPVCFromSnapshot(ns, tempPVC, src.Name); err != nil {
			return "", 0, fmt.Errorf("create temp PVC: %s", explainAccess(ns, err))
		}
		sourcePVC = tempPVC
	}

	m.setPhase(record, CachePhaseExporting)

	// 3. Create a VMExport to get HTTP access to the PVC contents
	defer m.deleteVMExport(ns, exportName)
	log.Printf("[IMAGE-CACHE] Creating VMExport — name: %s, sourcePVC: %s, namespace: %s", exportName, sourcePVC, ns)
	if err := m.createVMExport(ns, exportName, sourcePVC); err != nil {
		return "", 0, fmt.Errorf("create VMExport: %s", explainAccess(ns, err))
	}

	// 4. Wait for export to be Ready; get internal URL + token
	internalURL, tokenSecretName, err := m.waitForExport(ns, exportName, tempPVC)
	if err != nil {
		return "", 0, fmt.Errorf("wait for export: %w", err)
	}
	log.Printf("[IMAGE-CACHE] VMExport ready — name: %s, downloadURL: %s", exportName, internalURL)

	token, err := m.getExportToken(ns, tokenSecretName)
	if err != nil {
		return "", 0, fmt.Errorf("get export token: %s", explainAccess(ns, err))
	}

	m.setPhase(record, CachePhaseDownloading)
	log.Printf("[IMAGE-CACHE] Starting download — image: %s, source: %s", record.Name, internalURL)

	// 5. Stream the image to a .part file, computing SHA256 on the fly. The cached
	// file is replaced only when the new one is complete: Ironic never gets a partial
	// file, and a download of the old copy that is still running keeps reading it.
	// The old copy (out of date, or there would be no prepare) goes first when the
	// cache has no room for both but would have without it: after an upgrade every
	// image cached by an older release is prepared again, and on a full cache that
	// would fail. An image of known size that can't fit even then isn't downloaded at
	// all, so it doesn't fill the cache for every other prepare. When the size isn't
	// known in advance, a download that runs out of space is tried once more without
	// the old copy.
	imgPath := filepath.Join(m.cacheDir, record.FileName)
	sizeKnown, dropped := false, false
	defer func() {
		if err != nil && dropped {
			err = fmt.Errorf("%w (the previous copy was removed to make room; prepare again)", err)
		}
	}()
	download := func() (string, int64, error) {
		return downloadAndHash(internalURL, token, imgPath+".part", func(need int64) error {
			sizeKnown = need > 0
			d, err := m.makeRoom(imgPath, need)
			dropped = d || dropped
			return err
		})
	}
	hash, size, err = download()
	if cacheFull(err) && !sizeKnown && m.dropOldCopy(imgPath, "the download ran out of space") {
		dropped = true
		os.Remove(imgPath + ".part")
		hash, size, err = download()
	}
	if err != nil {
		os.Remove(imgPath + ".part")
		if cacheFull(err) {
			return "", 0, fmt.Errorf("download: %w (the image-cache PVC is full: delete cached images that are no longer needed, or enlarge the PVC)", err)
		}
		return "", 0, fmt.Errorf("download: %w", err)
	}

	log.Printf("[IMAGE-CACHE] SHA-256 computed — image: %s, hash: %s", record.Name, hash)

	// 6. Swap in the image and its .sha256sum, then record its source. Until the
	// metadata is written the file counts as stale (also after a crash).
	if err := m.publish(imgPath, record, hash); err != nil {
		return "", 0, err
	}
	return hash, size, nil
}

// cacheFull: the cache PVC is out of space, or out of quota (for example a CephFS
// volume at its quota).
func cacheFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// makeRoom checks that a download of need bytes (its Content-Length; unknown: <= 0)
// fits in the cache. When the cache has less free space than that but deleting the
// cached copy the download replaces makes enough, it deletes that copy (dropped). When
// even that isn't enough, the download must not start: the error wraps ENOSPC, so it
// is reported as a full cache, and the old copy stays.
func (m *ImageCacheManager) makeRoom(imgPath string, need int64) (dropped bool, err error) {
	var st syscall.Statfs_t
	if need <= 0 || syscall.Statfs(m.cacheDir, &st) != nil {
		return false, nil
	}
	free := int64(st.Bavail) * int64(st.Bsize)
	if free >= need {
		return false, nil
	}
	old, statErr := os.Stat(imgPath)
	if statErr != nil {
		return false, fmt.Errorf("not started: the image is %s and the cache has %s free: %w", humanBytes(need), humanBytes(free), syscall.ENOSPC)
	}
	if free+old.Size() < need {
		log.Printf("[IMAGE-CACHE] Keeping %s: %s free plus its %s is less than the download needs (%s)",
			filepath.Base(imgPath), humanBytes(free), humanBytes(old.Size()), humanBytes(need))
		return false, fmt.Errorf("not started: the image is %s and the cache has %s free, %s with the old copy removed: %w",
			humanBytes(need), humanBytes(free), humanBytes(free+old.Size()), syscall.ENOSPC)
	}
	return m.dropOldCopy(imgPath, fmt.Sprintf("%s free, the download needs %s", humanBytes(free), humanBytes(need))), nil
}

// dropOldCopy deletes the cached copy (image, checksum, metadata) that the running
// prepare replaces, to free its space. It reports whether there was one.
func (m *ImageCacheManager) dropOldCopy(imgPath, why string) bool {
	if _, err := os.Stat(imgPath); err != nil {
		return false
	}
	log.Printf("[IMAGE-CACHE] Removing the outdated copy %s before its replacement is downloaded: %s", filepath.Base(imgPath), why)
	os.Remove(metaPath(imgPath))
	os.Remove(imgPath + ".sha256sum")
	os.Remove(imgPath)
	return true
}

// publish moves a finished download (<imgPath>.part, already synced to disk) into
// place with its checksum and metadata files.
func (m *ImageCacheManager) publish(imgPath string, record *CachedImage, hash string) error {
	sumPath := imgPath + ".sha256sum"
	checksumContent := fmt.Sprintf("%s  %s\n", hash, record.FileName)
	if err := writeFileSync(sumPath+".part", []byte(checksumContent)); err != nil {
		os.Remove(imgPath + ".part")
		return fmt.Errorf("write checksum file: %w", err)
	}
	os.Remove(metaPath(imgPath))
	if err := os.Rename(imgPath+".part", imgPath); err != nil {
		return fmt.Errorf("move image into place: %w", err)
	}
	if err := os.Rename(sumPath+".part", sumPath); err != nil {
		return fmt.Errorf("move checksum file into place: %w", err)
	}
	meta, _ := json.Marshal(cacheMeta{Namespace: record.Namespace, DataSourceName: record.DataSourceName, Source: record.Source})
	if err := writeFileSync(metaPath(imgPath), meta); err != nil {
		return fmt.Errorf("write cache metadata: %w", err)
	}
	return nil
}

// syncClose flushes a written file to disk and closes it, so a rename after it never
// publishes a file whose data a node crash could still lose.
func syncClose(f *os.File) error {
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", f.Name(), err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", f.Name(), err)
	}
	return nil
}

// writeFileSync is os.WriteFile followed by syncClose.
func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return syncClose(f)
}

// ── Kubernetes helpers ──────────────────────────────────────────────────

// resolveSource returns the PVC or VolumeSnapshot a DataSource points to now, with
// its UID. Only sources in the DataSource's own namespace are used: that is the
// namespace prepare is allowed to export from.
func (m *ImageCacheManager) resolveSource(ns, name string) (ImageSource, error) {
	path := fmt.Sprintf("/apis/cdi.kubevirt.io/v1beta1/namespaces/%s/datasources/%s", ns, name)
	ds, err := m.k8s.Get(path)
	if err != nil {
		return ImageSource{}, fmt.Errorf("get DataSource %s/%s: %w", ns, name, err)
	}

	status, _ := ds["status"].(map[string]interface{})
	source, _ := status["source"].(map[string]interface{})
	if source == nil {
		return ImageSource{}, fmt.Errorf("DataSource %s/%s has no status.source (not ready yet?)", ns, name)
	}

	var src ImageSource
	var ref map[string]interface{}
	if pvc, ok := source["pvc"].(map[string]interface{}); ok && pvc["name"] != nil {
		src.Kind, ref = "pvc", pvc
		path = "/api/v1/namespaces/%s/persistentvolumeclaims/%s"
	} else if snap, ok := source["snapshot"].(map[string]interface{}); ok && snap["name"] != nil {
		src.Kind, ref = "snapshot", snap
		path = "/apis/snapshot.storage.k8s.io/v1/namespaces/%s/volumesnapshots/%s"
	} else {
		return ImageSource{}, fmt.Errorf("DataSource %s/%s has no PVC or snapshot source", ns, name)
	}
	src.Name, _ = ref["name"].(string)
	if refNS, _ := ref["namespace"].(string); refNS != "" && refNS != ns {
		return ImageSource{}, fmt.Errorf("DataSource %s/%s points to namespace %s; only sources in its own namespace can be prepared", ns, name, refNS)
	}
	if validate.DNS1123Subdomain(src.Name) != nil {
		return ImageSource{}, fmt.Errorf("DataSource %s/%s points to an invalid %s name %q", ns, name, src.Kind, src.Name)
	}

	obj, err := m.k8s.Get(fmt.Sprintf(path, ns, src.Name))
	if err != nil {
		return ImageSource{}, fmt.Errorf("get %s %s/%s of DataSource %s: %w", src.Kind, ns, src.Name, name, err)
	}
	meta, _ := obj["metadata"].(map[string]interface{})
	src.UID, _ = meta["uid"].(string)
	return src, nil
}

// createFresh creates obj. An object of that name left over from an earlier run (a
// crash, or a delete still finishing) is deleted first and never reused: it may hold
// an older image.
func (m *ImageCacheManager) createFresh(listPath, itemPath string, obj map[string]interface{}) error {
	_, err := m.k8s.Create(listPath, obj)
	if !kubeclient.IsStatus(err, http.StatusConflict) {
		return err
	}
	log.Printf("[IMAGE-CACHE] %s is left over from an earlier run; replacing it", itemPath)
	if err := m.k8s.Delete(itemPath); err != nil {
		return err
	}
	deadline := time.Now().Add(leftoverDeleteWait)
	for {
		_, err := m.k8s.Get(itemPath)
		if kubeclient.IsStatus(err, http.StatusNotFound) {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s is still being deleted after %v", itemPath, leftoverDeleteWait)
		}
		m.wait()
	}
	_, err = m.k8s.Create(listPath, obj)
	return err
}

// cleanupLeftovers deletes what an earlier run left behind when it stopped
// mid-prepare: its VirtualMachineExports (bmh-cache-*, labelled as this service's),
// for PVC-backed images too, and its temporary snapshot-restore PVCs (bmh-temp-*,
// labelled). An export's exporter pod keeps the PVC it serves in use (the golden
// image's PVC, or a temporary one) until the export's TTL ends; its token Secret is
// owned by the export and goes with it. It runs before the API serves, so no prepare
// of this process is using them. The exports go first: Kubernetes keeps a PVC that a
// pod still mounts (also one already being deleted) until that pod is gone. A
// namespace this backend has no access to yet is skipped (prepare replaces a leftover
// export, and deletes it before it re-creates the temporary PVC).
func (m *ImageCacheManager) cleanupLeftovers() {
	for _, ns := range m.allowedNamespaces {
		exports, exportsErr := m.listOwn(fmt.Sprintf("/apis/export.kubevirt.io/v1beta1/namespaces/%s/virtualmachineexports", ns), exportSelector, exportPrefix)
		noAccess := kubeclient.IsStatus(exportsErr, http.StatusForbidden)
		switch {
		case noAccess: // expected until the first prepare there grants it
			log.Printf("[IMAGE-CACHE] No image-export access in %s yet; leftover check skipped", ns)
		case exportsErr != nil:
			log.Printf("[IMAGE-CACHE] Leftover VMExport check skipped in %s: %v", ns, exportsErr)
		}
		for _, meta := range exports {
			log.Printf("[IMAGE-CACHE] Deleting leftover VMExport %s/%s", ns, meta["name"])
			m.deleteVMExport(ns, fmt.Sprint(meta["name"]))
		}
		pvcs, err := m.listOwn(fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims", ns), tempPVCSelector, tempPVCPrefix)
		if err != nil {
			if !noAccess || !kubeclient.IsStatus(err, http.StatusForbidden) {
				log.Printf("[IMAGE-CACHE] Leftover temp PVC check skipped in %s: %v", ns, err)
			}
			continue
		}
		for _, meta := range pvcs {
			name := fmt.Sprint(meta["name"])
			if exportsErr != nil { // the export of the same DataSource, by name
				m.deleteVMExport(ns, exportPrefix+strings.TrimPrefix(name, tempPVCPrefix))
			}
			if meta["deletionTimestamp"] == nil {
				log.Printf("[IMAGE-CACHE] Deleting leftover temp PVC %s/%s", ns, name)
				m.deletePVC(ns, name)
			}
		}
	}
}

// listOwn returns the metadata of the objects at listPath that match selector and
// whose names start with prefix. Errors are for the caller to log.
func (m *ImageCacheManager) listOwn(listPath, selector, prefix string) ([]map[string]interface{}, error) {
	list, err := m.k8s.do(http.MethodGet, listPath+"?labelSelector="+url.QueryEscape(selector), nil)
	if err != nil {
		return nil, err
	}
	var out []map[string]interface{}
	items, _ := list["items"].([]interface{})
	for _, raw := range items {
		o, _ := raw.(map[string]interface{})
		meta, _ := o["metadata"].(map[string]interface{})
		if name, _ := meta["name"].(string); strings.HasPrefix(name, prefix) {
			out = append(out, meta)
		}
	}
	return out, nil
}

// wait sleeps between API polls.
func (m *ImageCacheManager) wait() {
	d := m.poll
	if d <= 0 {
		d = vmExportPollInterval
	}
	time.Sleep(d)
}

func (m *ImageCacheManager) createPVCFromSnapshot(ns, pvcName, snapshotName string) error {
	snapPath := fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/namespaces/%s/volumesnapshots/%s", ns, snapshotName)
	snap, err := m.k8s.Get(snapPath)
	if err != nil {
		return fmt.Errorf("get VolumeSnapshot %s: %w", snapshotName, err)
	}

	restoreSize := "30Gi"
	if status, ok := snap["status"].(map[string]interface{}); ok {
		if rs, _ := status["restoreSize"].(string); rs != "" {
			restoreSize = rs
		}
	}
	// The restore must keep the volume mode the snapshot was taken in: the CSI
	// provisioner refuses one that changes it. Block when that isn't known.
	volumeMode, err := m.snapshotVolumeMode(snap)
	if err != nil {
		return err
	}
	if volumeMode != "Filesystem" {
		volumeMode = "Block"
	}
	log.Printf("[IMAGE-CACHE] Snapshot info — snapshot: %s, restoreSize: %s, volumeMode: %s", snapshotName, restoreSize, volumeMode)

	pvcSpec := map[string]interface{}{
		"dataSource": map[string]interface{}{
			"name":     snapshotName,
			"kind":     "VolumeSnapshot",
			"apiGroup": "snapshot.storage.k8s.io",
		},
		"accessModes": []string{"ReadWriteOnce"},
		"volumeMode":  volumeMode,
		"resources": map[string]interface{}{
			"requests": map[string]interface{}{
				"storage": restoreSize,
			},
		},
	}
	storageClass := m.storageClassForTempPVC(snap)
	if storageClass != "" {
		pvcSpec["storageClassName"] = storageClass
		log.Printf("[IMAGE-CACHE] Temp PVC storage class — name: %s", storageClass)
	} else {
		log.Printf("[IMAGE-CACHE] Temp PVC storage class omitted (cluster default)")
	}

	pvc := map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": map[string]interface{}{
			"name":      pvcName,
			"namespace": ns,
			"labels": map[string]interface{}{
				"app.kubernetes.io/managed-by": "oct-baremetal",
				"baremetal-dashboard/temp-pvc": "true",
			},
			// A disk image (disk.img on a Filesystem volume), so the VMExport serves it
			// as raw rather than as a directory archive. Block volumes always are.
			"annotations": map[string]interface{}{
				"cdi.kubevirt.io/storage.contentType": "kubevirt",
			},
		},
		"spec": pvcSpec,
	}

	pvcPath := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims", ns)
	getPath := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/%s", ns, pvcName)
	return m.createFresh(pvcPath, getPath, pvc)
}

// snapshotVolumeMode is the volume mode of the PVC a snapshot was taken from
// (spec.sourceVolumeMode of its VolumeSnapshotContent), or "" when unknown. Refused
// (403) means this backend's cluster-wide ClusterRole is older than this backend: an
// error, since restoring a Filesystem snapshot as Block would only fail later.
func (m *ImageCacheManager) snapshotVolumeMode(snap map[string]interface{}) (string, error) {
	status, _ := snap["status"].(map[string]interface{})
	content, _ := status["boundVolumeSnapshotContentName"].(string)
	if validate.DNS1123Subdomain(content) != nil {
		return "", nil
	}
	vsc, err := m.k8s.Get("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/" + content)
	if kubeclient.IsStatus(err, http.StatusForbidden) {
		// Not wrapped: explainAccess must not add the image-namespace grant hint.
		return "", fmt.Errorf("ClusterRole %s is missing or out of date (it may not get volumesnapshotcontents). Update Bare Metal Hosts from the storefront (or apply discovery-service/deploy/rbac.yaml)", cacheRoleName)
	}
	if err != nil {
		log.Printf("[IMAGE-CACHE] Could not get VolumeSnapshotContent %s: %v", content, err)
		return "", nil
	}
	spec, _ := vsc["spec"].(map[string]interface{})
	mode, _ := spec["sourceVolumeMode"].(string)
	return mode, nil
}

// tempPVCFailure reports a provisioning failure of the temporary PVC ("" if none yet):
// in its conditions, or, while it is Pending, a ProvisioningFailed warning event about
// it that waiting won't change (provisioningGivesUp).
func (m *ImageCacheManager) tempPVCFailure(ns, pvcName string) string {
	obj, err := m.k8s.Get(fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/%s", ns, pvcName))
	if err != nil {
		return ""
	}
	if msg := pvcProvisioningFailure(obj); msg != "" {
		return msg
	}
	// Events only while it waits to be provisioned: an old failure of a PVC that has
	// bound since doesn't count. By UID: events about an earlier PVC of the same name
	// are not about this one.
	status, _ := obj["status"].(map[string]interface{})
	if status["phase"] != "Pending" {
		return ""
	}
	meta, _ := obj["metadata"].(map[string]interface{})
	uid, _ := meta["uid"].(string)
	if uid == "" {
		return ""
	}
	selector := "involvedObject.uid=" + uid + ",reason=ProvisioningFailed"
	events, err := m.k8s.Get(fmt.Sprintf("/api/v1/namespaces/%s/events?fieldSelector=%s", ns, url.QueryEscape(selector)))
	if err != nil {
		return ""
	}
	items, _ := events["items"].([]interface{})
	for _, raw := range items {
		ev, _ := raw.(map[string]interface{})
		msg, _ := ev["message"].(string)
		if ev["type"] == "Warning" && provisioningGivesUp(msg) {
			return msg
		}
	}
	return ""
}

// provisioningGivesUp: a ProvisioningFailed message known to be final, which retrying
// doesn't fix: a restore that would change the snapshot's volume mode, a size smaller
// than the snapshot's, a StorageClass that doesn't exist. Other messages (CSI driver
// errors, a snapshot not bound yet, an API error, no target node yet) are often
// transient; the provisioner retries them, so they don't end the wait.
func provisioningGivesUp(msg string) bool {
	return strings.Contains(msg, "modifies the mode of the source volume") ||
		strings.Contains(msg, "is less than the size") ||
		(strings.Contains(msg, "storageclass.storage.k8s.io") && strings.Contains(msg, "not found"))
}

func pvcProvisioningFailure(obj map[string]interface{}) string {
	status, _ := obj["status"].(map[string]interface{})
	if status == nil {
		return ""
	}
	conds, _ := status["conditions"].([]interface{})
	for _, raw := range conds {
		c, _ := raw.(map[string]interface{})
		if c == nil {
			continue
		}
		typ, _ := c["type"].(string)
		msg, _ := c["message"].(string)
		if typ == "Resizing" {
			continue
		}
		if strings.Contains(strings.ToLower(msg), "not found") || strings.Contains(strings.ToLower(msg), "provisioning failed") {
			return msg
		}
	}
	return ""
}

// installStorageClass is the StorageClass chosen at storefront Add for PVC
// image-cache. Never hardcode a class name.
func (m *ImageCacheManager) installStorageClass() string {
	ns := podNamespace()
	pvc, err := m.k8s.Get(fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/image-cache", ns))
	if err != nil {
		log.Printf("[IMAGE-CACHE] Could not read image-cache PVC in %s: %v", ns, err)
		return ""
	}
	spec, _ := pvc["spec"].(map[string]interface{})
	if spec == nil {
		return ""
	}
	sc, _ := spec["storageClassName"].(string)
	return strings.TrimSpace(sc)
}

// storageClassForTempPVC uses the Add StorageClass when that class can restore
// the snapshot (same CSI driver as the VolumeSnapshotClass). Otherwise it
// picks a StorageClass with that driver — kubevirt default virt class, else
// cluster default, else first match. Never a hardcoded name.
func (m *ImageCacheManager) storageClassForTempPVC(snap map[string]interface{}) string {
	add := m.installStorageClass()
	driver := m.snapshotCSIDriver(snap)
	if add != "" {
		if driver == "" || m.storageClassProvisioner(add) == driver {
			return add
		}
		log.Printf("[IMAGE-CACHE] Add StorageClass %s cannot restore this snapshot (CSI driver %s); selecting a compatible class", add, driver)
	}
	if driver != "" {
		if match := m.storageClassForCSIDriver(driver); match != "" {
			return match
		}
	}
	return add
}

func (m *ImageCacheManager) snapshotCSIDriver(snap map[string]interface{}) string {
	spec, _ := snap["spec"].(map[string]interface{})
	if spec == nil {
		return ""
	}
	snapClass, _ := spec["volumeSnapshotClassName"].(string)
	if snapClass == "" {
		return ""
	}
	vsc, err := m.k8s.Get("/apis/snapshot.storage.k8s.io/v1/volumesnapshotclasses/" + snapClass)
	if err != nil {
		log.Printf("[IMAGE-CACHE] Could not get VolumeSnapshotClass %s: %v", snapClass, err)
		return ""
	}
	driver, _ := vsc["driver"].(string)
	return strings.TrimSpace(driver)
}

func (m *ImageCacheManager) storageClassProvisioner(name string) string {
	if name == "" {
		return ""
	}
	sc, err := m.k8s.Get("/apis/storage.k8s.io/v1/storageclasses/" + name)
	if err != nil {
		log.Printf("[IMAGE-CACHE] Could not get StorageClass %s: %v", name, err)
		return ""
	}
	p, _ := sc["provisioner"].(string)
	return strings.TrimSpace(p)
}

func (m *ImageCacheManager) storageClassForCSIDriver(driver string) string {
	list, err := m.k8s.Get("/apis/storage.k8s.io/v1/storageclasses")
	if err != nil {
		log.Printf("[IMAGE-CACHE] Could not list StorageClasses: %v", err)
		return ""
	}
	items, _ := list["items"].([]interface{})
	var first, k8sDefault, virtDefault string
	for _, raw := range items {
		sc, _ := raw.(map[string]interface{})
		if sc == nil {
			continue
		}
		prov, _ := sc["provisioner"].(string)
		if prov != driver {
			continue
		}
		meta, _ := sc["metadata"].(map[string]interface{})
		name, _ := meta["name"].(string)
		if name == "" {
			continue
		}
		if first == "" {
			first = name
		}
		ann, _ := meta["annotations"].(map[string]interface{})
		if fmt.Sprint(ann["storageclass.kubevirt.io/is-default-virt-class"]) == "true" {
			virtDefault = name
		}
		if fmt.Sprint(ann["storageclass.kubernetes.io/is-default-class"]) == "true" {
			k8sDefault = name
		}
	}
	if virtDefault != "" {
		return virtDefault
	}
	if k8sDefault != "" {
		return k8sDefault
	}
	return first
}

func (m *ImageCacheManager) createVMExport(ns, exportName, pvcName string) error {
	obj := map[string]interface{}{
		"apiVersion": "export.kubevirt.io/v1beta1",
		"kind":       "VirtualMachineExport",
		"metadata": map[string]interface{}{
			"name":      exportName,
			"namespace": ns,
			"labels": map[string]interface{}{
				"app.kubernetes.io/managed-by": "oct-baremetal",
			},
		},
		"spec": map[string]interface{}{
			"source": map[string]interface{}{
				"apiGroup": "",
				"kind":     "PersistentVolumeClaim",
				"name":     pvcName,
			},
			"ttlDuration": vmExportTTL,
		},
	}
	path := fmt.Sprintf("/apis/export.kubevirt.io/v1beta1/namespaces/%s/virtualmachineexports", ns)
	return m.createFresh(path, path+"/"+exportName, obj)
}

// exportTimeout is how long to wait for a VMExport to be Ready: longer when it exports
// a temporary PVC that is still being restored from a snapshot.
func exportTimeout(tempPVC string) time.Duration {
	if tempPVC != "" {
		return snapshotExportPollTimeout
	}
	return vmExportPollTimeout
}

// waitForExport waits until the VMExport is Ready. tempPVC, if set, is the temporary
// PVC it exports: a provisioning failure of that PVC ends the wait early.
func (m *ImageCacheManager) waitForExport(ns, exportName, tempPVC string) (internalURL, tokenSecret string, err error) {
	path := fmt.Sprintf("/apis/export.kubevirt.io/v1beta1/namespaces/%s/virtualmachineexports/%s", ns, exportName)
	timeout := exportTimeout(tempPVC)
	log.Printf("[IMAGE-CACHE] Waiting for VMExport ready — name: %s, timeout: %v", exportName, timeout)
	deadline := time.Now().Add(timeout)
	lastLogPhase := ""

	for time.Now().Before(deadline) {
		obj, err := m.k8s.Get(path)
		status, _ := obj["status"].(map[string]interface{})
		phase, _ := status["phase"].(string)
		if err != nil || phase != "Ready" {
			if phase != lastLogPhase {
				log.Printf("[IMAGE-CACHE] VMExport polling — name: %s, phase: %s", exportName, phase)
				lastLogPhase = phase
			}
			if tempPVC != "" {
				if msg := m.tempPVCFailure(ns, tempPVC); msg != "" {
					return "", "", fmt.Errorf("temp PVC %s failed to provision: %s", tempPVC, msg)
				}
			}
			m.wait()
			continue
		}

		url, err := extractInternalDownloadURL(status)
		if err != nil {
			log.Printf("[IMAGE-CACHE] ERROR: failed to extract download URL from VMExport — name: %s, detail: %v", exportName, err)
			return "", "", err
		}
		tokenRef, _ := status["tokenSecretRef"].(string)
		if tokenRef == "" {
			log.Printf("[IMAGE-CACHE] ERROR: VMExport missing tokenSecretRef — name: %s", exportName)
			return "", "", fmt.Errorf("VMExport %s missing tokenSecretRef", exportName)
		}
		return url, tokenRef, nil
	}
	log.Printf("[IMAGE-CACHE] ERROR: VMExport not ready within timeout — name: %s, timeout: %v", exportName, timeout)
	return "", "", fmt.Errorf("VMExport %s not Ready within %v", exportName, timeout)
}

func (m *ImageCacheManager) getExportToken(ns, secretName string) (string, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", ns, secretName)
	secret, err := m.k8s.Get(path)
	if err != nil {
		log.Printf("[IMAGE-CACHE] ERROR: failed to get export token secret — namespace: %s, secret: %s, detail: %v", ns, secretName, err)
		return "", err
	}
	data, _ := secret["data"].(map[string]interface{})
	if data == nil {
		log.Printf("[IMAGE-CACHE] ERROR: export token secret has no data — secret: %s", secretName)
		return "", fmt.Errorf("secret %s has no data", secretName)
	}
	tokenB64, _ := data["token"].(string)
	if tokenB64 == "" {
		log.Printf("[IMAGE-CACHE] ERROR: export token secret missing token field — secret: %s", secretName)
		return "", fmt.Errorf("secret %s has no token field", secretName)
	}
	decoded, err := base64.StdEncoding.DecodeString(tokenB64)
	if err != nil {
		log.Printf("[IMAGE-CACHE] ERROR: failed to decode export token — secret: %s, detail: %v", secretName, err)
		return "", fmt.Errorf("decode token: %w", err)
	}
	return string(decoded), nil
}

func (m *ImageCacheManager) deleteVMExport(ns, name string) {
	path := fmt.Sprintf("/apis/export.kubevirt.io/v1beta1/namespaces/%s/virtualmachineexports/%s", ns, name)
	if err := m.k8s.Delete(path); err != nil {
		log.Printf("[IMAGE-CACHE] warning: delete VMExport %s: %v", name, err)
	} else {
		log.Printf("[IMAGE-CACHE] Deleted VMExport %s", name)
	}
}

func (m *ImageCacheManager) deletePVC(ns, name string) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/%s", ns, name)
	if err := m.k8s.Delete(path); err != nil {
		log.Printf("[IMAGE-CACHE] warning: delete temp PVC %s: %v", name, err)
	} else {
		log.Printf("[IMAGE-CACHE] Deleted temp PVC %s", name)
	}
}

// ── Download + hash ─────────────────────────────────────────────────────

// downloadAndHash streams an image from the VMExport server to a local file,
// computing the SHA-256 checksum on the fly via io.MultiWriter. beforeWrite gets the
// response's Content-Length (-1 if unknown) before the file is created; an error from
// it ends the download there.
func downloadAndHash(imageURL, token, destPath string, beforeWrite func(contentLength int64) error) (string, int64, error) {
	client := &http.Client{
		Timeout: 0,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			WriteBufferSize: 256 << 10,
			ReadBufferSize:  256 << 10,
			// One request per client: nothing to reuse, so keep no idle connection open.
			DisableKeepAlives: true,
		},
	}

	req, err := http.NewRequest(http.MethodGet, imageURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("x-kubevirt-export-token", token)

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("export request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", 0, fmt.Errorf("export server returned %d: %s", resp.StatusCode, string(body))
	}

	contentLength := resp.ContentLength
	if contentLength > 0 {
		log.Printf("[IMAGE-CACHE] Download starting — expectedSize: %s (%d bytes)", humanBytes(contentLength), contentLength)
	}
	if err := beforeWrite(contentLength); err != nil {
		return "", 0, err
	}

	f, err := os.Create(destPath)
	if err != nil {
		return "", 0, fmt.Errorf("create file: %w", err)
	}
	defer f.Close() // early returns; the normal path closes it in syncClose

	hasher := sha256.New()
	dest := io.MultiWriter(f, hasher)

	downloadStart := time.Now()
	var totalWritten int64
	buf := make([]byte, 256<<10)
	lastLog := downloadStart
	for {
		nr, readErr := resp.Body.Read(buf)
		if nr > 0 {
			nw, writeErr := dest.Write(buf[:nr])
			if writeErr != nil {
				return "", 0, fmt.Errorf("write failed after %d bytes: %w", totalWritten, writeErr)
			}
			totalWritten += int64(nw)

			if time.Since(lastLog) >= 30*time.Second {
				elapsed := time.Since(downloadStart)
				if contentLength > 0 {
					pct := float64(totalWritten) / float64(contentLength) * 100
					log.Printf("[IMAGE-CACHE] Download progress — downloaded: %s / %s (%.1f%%), elapsed: %v",
						humanBytes(totalWritten), humanBytes(contentLength), pct, elapsed.Round(time.Second))
				} else {
					log.Printf("[IMAGE-CACHE] Download progress — downloaded: %s, elapsed: %v",
						humanBytes(totalWritten), elapsed.Round(time.Second))
				}
				lastLog = time.Now()
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			return "", 0, fmt.Errorf("read failed after %d bytes: %w", totalWritten, readErr)
		}
	}
	if err := syncClose(f); err != nil {
		return "", 0, err
	}

	elapsed := time.Since(downloadStart)
	log.Printf("[IMAGE-CACHE] Download complete — size: %s (%d bytes), duration: %v", humanBytes(totalWritten), totalWritten, elapsed.Round(time.Second))

	return hex.EncodeToString(hasher.Sum(nil)), totalWritten, nil
}

// extractInternalDownloadURL picks the raw image URL from VMExport status.links.internal.
func extractInternalDownloadURL(status map[string]interface{}) (string, error) {
	links, _ := status["links"].(map[string]interface{})
	if links == nil {
		return "", fmt.Errorf("no links in VMExport status")
	}
	internal, _ := links["internal"].(map[string]interface{})
	if internal == nil {
		return "", fmt.Errorf("no internal links")
	}
	volumes, _ := internal["volumes"].([]interface{})
	if len(volumes) == 0 {
		return "", fmt.Errorf("no volumes in internal links")
	}

	vol, _ := volumes[0].(map[string]interface{})
	formats, _ := vol["formats"].([]interface{})

	for _, f := range formats {
		fo, _ := f.(map[string]interface{})
		if fmtStr, _ := fo["format"].(string); fmtStr == "raw" {
			if u, _ := fo["url"].(string); u != "" {
				return u, nil
			}
		}
	}
	for _, f := range formats {
		fo, _ := f.(map[string]interface{})
		if u, _ := fo["url"].(string); u != "" {
			log.Printf("[IMAGE-CACHE] No raw format available, falling back to format: %v", fo["format"])
			return u, nil
		}
	}
	return "", fmt.Errorf("no download URL in VMExport formats")
}

// ── Helpers ─────────────────────────────────────────────────────────────

func (m *ImageCacheManager) setPhase(record *CachedImage, phase CachePhase) {
	m.mu.Lock()
	record.Phase = phase
	m.mu.Unlock()
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
