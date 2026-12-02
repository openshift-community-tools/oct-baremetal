package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/openshift-community-tools/oct-storefront/backend-security-kit/auth"
	"github.com/openshift-community-tools/oct-storefront/backend-security-kit/kubeclient"
)

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// M-BM-1: every API call the backend makes with its ServiceAccount, on every path
// (startup, prepare from a PVC and from a snapshot, status, list, discovery), is
// allowed by deploy/rbac.yaml plus the RoleBinding the admin's first prepare creates
// in the image namespace. That namespace has OpenShift Virtualization's view Role, so
// the backend can read DataSources there before the grant: the first prepare must
// still create the RoleBinding.
func TestShippedRBACCoversEveryCall(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Enforce)

	if code, _ := prepare(t, h, "viewer", defaultOSImagesNS, "rhel9"); code != 403 {
		t.Fatalf("viewer prepare: %d, want 403", code)
	}

	// The admin's first prepare grants access (RoleBinding with the admin's token).
	code, img := prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
	if code != 200 {
		t.Fatalf("prepare rhel9: %d %s", code, img.Error)
	}
	if f.get("/apis/rbac.authorization.k8s.io/v1/namespaces/"+defaultOSImagesNS+"/rolebindings/"+exportBindingName) == nil {
		t.Fatal("no RoleBinding created in the image namespace")
	}
	deniedBeforeGrant := f.deniedCalls()
	for _, d := range deniedBeforeGrant {
		if !strings.Contains(d, " ns="+defaultOSImagesNS+" ") {
			t.Errorf("denied outside the image namespace: %s", d)
		}
	}
	if got := waitDone(t, h, "rhel9"); got.Phase != CachePhaseReady || got.SHA256 != sha("rhel9 image A") {
		t.Fatalf("rhel9: %+v", got)
	}
	if got := readFile(t, m, "rhel9.img"); got != "rhel9 image A" {
		t.Fatalf("rhel9.img = %q", got)
	}

	// Snapshot-backed: temp PVC, export, cleanup.
	if code, img := prepare(t, h, "admin", defaultOSImagesNS, "fedora"); code != 200 {
		t.Fatalf("prepare fedora: %d %s", code, img.Error)
	}
	if got := waitDone(t, h, "fedora"); got.Phase != CachePhaseReady {
		t.Fatalf("fedora: %+v", got)
	}
	if f.get("/api/v1/namespaces/"+defaultOSImagesNS+"/persistentvolumeclaims/"+tempPVCPrefix+"fedora") != nil {
		t.Error("temp PVC left behind")
	}
	if !contains(f.calls(), "list storage.k8s.io/storageclasses ns= name=") {
		t.Error("the StorageClass list path was not exercised")
	}
	if f.get("/apis/export.kubevirt.io/v1beta1/namespaces/"+defaultOSImagesNS+"/virtualmachineexports/bmh-cache-fedora") != nil {
		t.Error("VMExport left behind")
	}

	if code, body := callBody(h, "GET", "/api/v1/image-cache/list", "viewer", ""); code != 200 || strings.Count(body, `"phase":"ready"`) != 2 {
		t.Fatalf("list: %d %s", code, body)
	}
	_ = clusterGuard(NewK8sClient(f.client()))(context.Background())
	newTestCache(t, f, m.cacheDir) // restart: startup cleanup with the grant

	if d := f.deniedCalls(); len(d) != len(deniedBeforeGrant) {
		t.Fatalf("only calls before the grant may be denied: %v", d)
	}
	// Allowed by what ships (rbac.yaml and the image-export RoleBinding), not only by
	// OpenShift Virtualization's view Role.
	shipped := loadRBAC(t)
	shipped.bindings[defaultOSImagesNS] = []string{"ClusterRole/" + exportRoleName}
	for _, c := range f.callList() {
		if !shipped.allows(c.verb, c.group, c.resource, c.ns, c.name) {
			t.Errorf("not allowed by rbac.yaml and the image-export RoleBinding: %s", c)
		}
		t.Logf("allowed: %s", c)
	}

	// What the ServiceAccount can no longer do anywhere else.
	r := loadRBAC(t)
	for _, c := range []struct{ verb, group, resource, ns, name string }{
		{"get", "", "secrets", "kube-system", "any"},
		{"get", "", "secrets", defaultOSImagesNS, "any"}, // only once the RoleBinding exists
		{"create", "export.kubevirt.io", "virtualmachineexports", "team-a", ""},
		{"list", "export.kubevirt.io", "virtualmachineexports", "team-a", ""},
		{"list", "", "events", "team-a", ""},
		{"create", "", "persistentvolumeclaims", "team-a", ""},
		{"delete", "", "persistentvolumeclaims", "team-a", "data"},
		{"get", "cdi.kubevirt.io", "datasources", "team-a", "x"},
		{"get", "route.openshift.io", "routes", "team-a", "x"},
		{"get", "", "persistentvolumeclaims", "oct-baremetal", "other"},
		{"get", "config.openshift.io", "networks", "", "other"},
	} {
		if r.allows(c.verb, c.group, c.resource, c.ns, c.name) {
			t.Errorf("rbac.yaml allows %+v", c)
		}
	}
}

// The access check asks for exactly what ClusterRole discovery-service-image-export
// grants: a rule the pipeline needs but the check skips would never be granted.
func TestExportAccessMatchesTheClusterRole(t *testing.T) {
	want, got := map[string]bool{}, map[string]bool{}
	for _, r := range loadRBAC(t).clusterRoles[exportRoleName] {
		if len(r.ResourceNames) > 0 {
			t.Errorf("rule %+v has resourceNames, which the access check doesn't ask about", r)
		}
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				for _, v := range r.Verbs {
					want[v+" "+g+"/"+res] = true
				}
			}
		}
	}
	for _, ra := range exportAccess {
		got[ra.Verb+" "+ra.Group+"/"+ra.Resource] = true
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("exportAccess %v, ClusterRole %s %v", got, exportRoleName, want)
	}
}

// A user who may prepare images but not grant access gets an answer that says what to
// do; nothing is granted through this backend. Once an admin has granted it, the same
// user can prepare. A user who may not prepare is refused by the permission checks,
// also in audit mode (writes are always enforced).
func TestPrepareWithoutAccessExplainsTheGrant(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Audit)

	if code, img := prepare(t, h, "viewer", defaultOSImagesNS, "rhel9"); code != http.StatusForbidden {
		t.Fatalf("viewer prepare in audit mode: %d %s, want 403", code, img.Error)
	}

	code, img := prepare(t, h, "operator", defaultOSImagesNS, "rhel9")
	if code != http.StatusBadGateway || !strings.Contains(img.Error, "may not create virtualmachineexports (export.kubevirt.io)") ||
		!strings.Contains(img.Error, "oc create rolebinding "+exportBindingName+" -n "+defaultOSImagesNS) {
		t.Fatalf("prepare without access: %d %s", code, img.Error)
	}
	if f.get("/apis/rbac.authorization.k8s.io/v1/namespaces/"+defaultOSImagesNS+"/rolebindings/"+exportBindingName) != nil {
		t.Fatal("the operator created the RoleBinding")
	}
	if n := f.count("virtualmachineexports"); n != 0 {
		t.Fatalf("%d VMExports created without access", n)
	}

	f.grant(defaultOSImagesNS)
	if code, img := prepare(t, h, "operator", defaultOSImagesNS, "rhel9"); code != 200 {
		t.Fatalf("operator prepare after the grant: %d %s", code, img.Error)
	}
	if got := waitDone(t, h, "rhel9"); got.Phase != CachePhaseReady {
		t.Fatalf("rhel9: %+v", got)
	}
}

// A RoleBinding of that name that grants another role, or to another subject, does
// not count as the grant: the answer says how to replace it.
func TestExistingBindingThatGrantsSomethingElse(t *testing.T) {
	sa := obj{"kind": "ServiceAccount", "name": serviceAccountName, "namespace": "oct-baremetal"}
	for name, rb := range map[string]obj{
		"other role":    {"roleRef": obj{"kind": "ClusterRole", "name": "view"}, "subjects": []interface{}{sa}},
		"other subject": {"roleRef": obj{"kind": "ClusterRole", "name": exportRoleName}, "subjects": []interface{}{obj{"kind": "ServiceAccount", "name": "other", "namespace": "team-a"}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeCluster(t)
			f.seedPlatform()
			f.seedImages(defaultOSImagesNS)
			f.put("/apis/rbac.authorization.k8s.io/v1/namespaces/"+defaultOSImagesNS+"/rolebindings/"+exportBindingName, rb)
			m := newTestCache(t, f, "")
			h := api(t, f, m, auth.Enforce)

			code, img := prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
			fix := "oc delete rolebinding " + exportBindingName + " -n " + defaultOSImagesNS + " && oc create rolebinding " + exportBindingName
			if code == 200 || !strings.Contains(img.Error, "does not grant ClusterRole "+exportRoleName) || !strings.Contains(img.Error, fix) {
				t.Fatalf("prepare with a wrong binding: %d %s", code, img.Error)
			}
		})
	}
}

// The right RoleBinding while the backend still lacks a rule (its ClusterRole was
// deleted, or is older than this backend): the answer says so instead of the grant.
func TestExistingBindingWithAnOutdatedClusterRole(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	// The binding exists, but grants nothing (not added to the fake's RBAC).
	f.put("/apis/rbac.authorization.k8s.io/v1/namespaces/"+defaultOSImagesNS+"/rolebindings/"+exportBindingName, obj{
		"roleRef":  obj{"kind": "ClusterRole", "name": exportRoleName},
		"subjects": []interface{}{obj{"kind": "ServiceAccount", "name": serviceAccountName, "namespace": "oct-baremetal"}},
	})
	m := newTestCache(t, f, "")
	m.poll = 100 * time.Millisecond
	h := api(t, f, m, auth.Enforce)

	start := time.Now()
	code, img := prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
	if code == 200 || !strings.Contains(img.Error, "ClusterRole "+exportRoleName+" is missing or out of date") {
		t.Fatalf("prepare: %d %s", code, img.Error)
	}
	if took := time.Since(start); took >= m.poll {
		t.Errorf("the answer took %v: it waited for an RBAC change although the binding was already there", took)
	}
}

// After creating the RoleBinding, prepare waits for the API server to apply it; when
// it never grants the rules (the ClusterRole was deleted), the answer says so.
func TestNewBindingIsWaitedFor(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.mu.Lock()
	delete(f.rbac.clusterRoles, exportRoleName)
	f.mu.Unlock()
	m := newTestCache(t, f, "")
	m.poll = 10 * time.Millisecond
	h := api(t, f, m, auth.Enforce)

	start := time.Now()
	code, img := prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
	if code == 200 || !strings.Contains(img.Error, "ClusterRole "+exportRoleName+" is missing or out of date") {
		t.Fatalf("prepare: %d %s", code, img.Error)
	}
	if f.get("/apis/rbac.authorization.k8s.io/v1/namespaces/"+defaultOSImagesNS+"/rolebindings/"+exportBindingName) == nil {
		t.Fatal("no RoleBinding created")
	}
	if took := time.Since(start); took < 10*m.poll {
		t.Errorf("the answer took %v: no wait for the new RoleBinding", took)
	}
}

// A binding to an older ClusterRole (it may export, but lacks a newer rule): a user who
// may not grant gets told the ClusterRole is out of date, not to create the binding. A
// current cached copy is still served, since serving it needs no export.
func TestOutdatedClusterRole(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Enforce)
	prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
	if got := waitDone(t, h, "rhel9"); got.Phase != CachePhaseReady {
		t.Fatalf("rhel9: %+v", got)
	}

	// Now the binding refers to a ClusterRole without list on events.
	f.mu.Lock()
	var older []rbacRule
	for _, r := range f.rbac.clusterRoles[exportRoleName] {
		if r.Resources[0] != "events" {
			older = append(older, r)
		}
	}
	f.rbac.clusterRoles["older-export"] = older
	f.rbac.bindings[defaultOSImagesNS] = []string{"Role/os-images.kubevirt.io:view", "ClusterRole/older-export"}
	f.mu.Unlock()

	if code, img := prepare(t, h, "operator", defaultOSImagesNS, "rhel9"); code != 200 || img.Phase != CachePhaseReady {
		t.Fatalf("prepare of a current cached image: %d %+v", code, img)
	}
	code, img := prepare(t, h, "operator", defaultOSImagesNS, "fedora")
	if code == 200 || !strings.Contains(img.Error, "ClusterRole "+exportRoleName+" is missing or out of date") || strings.Contains(img.Error, "oc create rolebinding") {
		t.Fatalf("prepare with an outdated ClusterRole: %d %s", code, img.Error)
	}
}

// M-BM-4: the cache follows the DataSource. A new image (other PVC, or the same name
// with a new UID) makes the cached copy stale; prepare replaces it; a restart keeps
// the key; files from older releases (no metadata) are stale.
func TestCacheFollowsTheDataSource(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Enforce)

	prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
	waitDone(t, h, "rhel9")
	if code, img := prepare(t, h, "admin", defaultOSImagesNS, "rhel9"); code != 200 || img.Phase != CachePhaseReady {
		t.Fatalf("second prepare: %d %+v", code, img)
	}
	if n := f.count("virtualmachineexports"); n != 1 {
		t.Fatalf("a current cache entry was exported again (%d exports)", n)
	}

	// A DataImportCron imported a newer image.
	dsPath := "/apis/cdi.kubevirt.io/v1beta1/namespaces/" + defaultOSImagesNS + "/datasources/rhel9"
	f.put(dsPath, obj{"status": obj{"source": obj{"pvc": obj{"name": "rhel9-b"}}}})
	f.put("/api/v1/namespaces/"+defaultOSImagesNS+"/persistentvolumeclaims/rhel9-b", obj{})
	f.exportData[defaultOSImagesNS+"/rhel9-b"] = "rhel9 image B"

	if got := status(t, h, "rhel9"); got.Phase != CachePhaseStale {
		t.Fatalf("status after the DataSource moved: %s", got.Phase)
	}
	if _, body := callBody(h, "GET", "/api/v1/image-cache/list", "viewer", ""); !strings.Contains(body, `"phase":"stale"`) {
		t.Fatalf("list after the DataSource moved: %s", body)
	}
	if code, img := prepare(t, h, "admin", defaultOSImagesNS, "rhel9"); code != 200 || img.Phase != CachePhaseQueued {
		t.Fatalf("prepare of a stale image: %d %+v", code, img)
	}
	if got := waitDone(t, h, "rhel9"); got.Phase != CachePhaseReady || got.SHA256 != sha("rhel9 image B") || got.Source.Name != "rhel9-b" {
		t.Fatalf("refreshed: %+v", got)
	}
	if got := readFile(t, m, "rhel9.img"); got != "rhel9 image B" {
		t.Fatalf("rhel9.img = %q", got)
	}
	if !strings.HasPrefix(readFile(t, m, "rhel9.img.sha256sum"), sha("rhel9 image B")) {
		t.Fatal("checksum file not replaced")
	}

	// A restart restores the key from the metadata: still current, not exported again.
	m2 := newTestCache(t, f, m.cacheDir)
	h2 := api(t, f, m2, auth.Enforce)
	if got := status(t, h2, "rhel9"); got.Phase != CachePhaseReady {
		t.Fatalf("after restart: %s", got.Phase)
	}

	// Same PVC name, new object (deleted and re-created): a different image.
	f.put("/api/v1/namespaces/"+defaultOSImagesNS+"/persistentvolumeclaims/rhel9-b", obj{})
	if got := status(t, h2, "rhel9"); got.Phase != CachePhaseStale {
		t.Fatalf("after the PVC was re-created: %s", got.Phase)
	}

	// A file from an older release has no metadata: stale until prepared again.
	os.WriteFile(filepath.Join(m.cacheDir, "old.img"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(m.cacheDir, "old.img.sha256sum"), []byte(sha("x")+"  old.img\n"), 0o644)
	m3 := newTestCache(t, f, m.cacheDir)
	if got := status(t, api(t, f, m3, auth.Enforce), "old"); got.Phase != CachePhaseStale {
		t.Fatalf("legacy entry: %s", got.Phase)
	}
}

// M-BM-4: the key includes the namespace; the default image namespace keeps the
// bare DataSource name.
func TestCacheKeyIncludesTheNamespace(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.seedImages("golden")
	f.exportData["golden/rhel9-a"] = "golden rhel9"
	f.grant(defaultOSImagesNS)
	f.grant("golden")
	m := newTestCache(t, f, "", defaultOSImagesNS, "golden")
	h := api(t, f, m, auth.Enforce)

	_, a := prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
	_, b := prepare(t, h, "admin", "golden", "rhel9")
	if a.Name != "rhel9" || b.Name != "golden_rhel9" || b.FileName != "golden_rhel9.img" {
		t.Fatalf("names: %q %q (%q)", a.Name, b.Name, b.FileName)
	}
	waitDone(t, h, "rhel9")
	waitDone(t, h, "golden_rhel9")
	if readFile(t, m, "rhel9.img") != "rhel9 image A" || readFile(t, m, "golden_rhel9.img") != "golden rhel9" {
		t.Fatal("one namespace's image overwrote the other's")
	}
}

// M-BM-5: concurrent prepares of one image run one pipeline (one VMExport, one
// download); the others join it.
func TestConcurrentPreparesShareOnePipeline(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	f.block = make(chan struct{})
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Enforce)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, img := prepare(t, h, "admin", defaultOSImagesNS, "fedora"); code != 200 || img.Name != "fedora" {
				t.Errorf("prepare: %d %+v", code, img)
			}
		}()
	}
	wg.Wait()

	// Deleting an image that is being prepared is refused.
	if code, _ := callBody(h, "DELETE", "/api/v1/image-cache/fedora", "admin", ""); code != http.StatusConflict {
		t.Errorf("delete while preparing: %d, want 409", code)
	}
	close(f.block)
	if got := waitDone(t, h, "fedora"); got.Phase != CachePhaseReady {
		t.Fatalf("fedora: %+v", got)
	}
	if n := f.count("virtualmachineexports"); n != 1 {
		t.Errorf("%d VMExports for one image", n)
	}
	if n := f.count("persistentvolumeclaims"); n != 1 {
		t.Errorf("%d temp PVCs for one image", n)
	}
	if n := f.downloadCount(); n != 1 {
		t.Errorf("%d downloads for one image", n)
	}
	if code, _ := callBody(h, "DELETE", "/api/v1/image-cache/fedora", "admin", ""); code != 200 {
		t.Errorf("delete when ready: %d", code)
	}
	for _, f := range []string{"fedora.img", "fedora.img.sha256sum", "fedora.img.json"} {
		if _, err := os.Stat(filepath.Join(m.cacheDir, f)); !os.IsNotExist(err) {
			t.Errorf("%s not deleted", f)
		}
	}
}

// An entry stays in progress until its pipeline's cleanup is done: a prepare during
// the cleanup joins the run instead of starting another one that would share (or lose)
// its VMExport and temporary PVC, and a delete is refused.
func TestPipelineIsInProgressUntilItsCleanupIsDone(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Enforce)
	f.pvcDeleteGate, f.pvcDeleteHeld = make(chan struct{}), make(chan struct{}, 1)
	release := sync.OnceFunc(func() { close(f.pvcDeleteGate) })
	t.Cleanup(release) // a failed check must not leave the fake API server blocked

	prepare(t, h, "admin", defaultOSImagesNS, "fedora")
	<-f.pvcDeleteHeld // the image is in the cache; the temp PVC delete is held
	if got := status(t, h, "fedora"); !got.inProgress() {
		t.Fatalf("during cleanup: %s, want in progress", got.Phase)
	}
	if code, img := prepare(t, h, "admin", defaultOSImagesNS, "fedora"); code != 200 || !img.inProgress() {
		t.Fatalf("prepare during cleanup: %d %+v", code, img)
	}
	if code, _ := callBody(h, "DELETE", "/api/v1/image-cache/fedora", "admin", ""); code != http.StatusConflict {
		t.Errorf("delete during cleanup: %d, want 409", code)
	}
	release()
	if got := waitDone(t, h, "fedora"); got.Phase != CachePhaseReady {
		t.Fatalf("fedora: %+v", got)
	}
	if n := f.count("virtualmachineexports"); n != 1 {
		t.Errorf("%d VMExports, want 1", n)
	}
	if f.get("/api/v1/namespaces/"+defaultOSImagesNS+"/persistentvolumeclaims/"+tempPVCPrefix+"fedora") != nil {
		t.Error("temp PVC left behind")
	}
}

// M-BM-5 / M-BM-4: an object left over from an earlier run (here a VMExport that
// still points to the old PVC) is replaced, never reused.
func TestLeftoverExportIsReplaced(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	exports := "/apis/export.kubevirt.io/v1beta1/namespaces/" + defaultOSImagesNS + "/virtualmachineexports"
	f.exportData[defaultOSImagesNS+"/rhel9-old"] = "old image"
	f.created("virtualmachineexports", defaultOSImagesNS, exports+"/bmh-cache-rhel9", obj{
		"metadata": obj{"name": "bmh-cache-rhel9"},
		"spec":     obj{"source": obj{"name": "rhel9-old"}},
	})
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Enforce)

	prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
	if got := waitDone(t, h, "rhel9"); got.Phase != CachePhaseReady || readFile(t, m, "rhel9.img") != "rhel9 image A" {
		t.Fatalf("got %+v / %q", got, readFile(t, m, "rhel9.img"))
	}
}

// M-BM-5: a temp PVC that never binds is still deleted.
func TestTempPVCRemovedWhenItNeverBinds(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	f.pvcFails = true
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Enforce)

	prepare(t, h, "admin", defaultOSImagesNS, "fedora")
	if got := waitDone(t, h, "fedora"); got.Phase != CachePhaseError || !strings.Contains(got.Error, "provisioning failed") {
		t.Fatalf("fedora: %+v", got)
	}
	if f.count("persistentvolumeclaims") != 1 || f.get("/api/v1/namespaces/"+defaultOSImagesNS+"/persistentvolumeclaims/"+tempPVCPrefix+"fedora") != nil {
		t.Fatal("the unbound temp PVC was left behind")
	}
	if f.get("/apis/export.kubevirt.io/v1beta1/namespaces/"+defaultOSImagesNS+"/virtualmachineexports/bmh-cache-fedora") != nil {
		t.Fatal("the VMExport of the unbound temp PVC was left behind")
	}
}

// A snapshot-backed prepare works with a WaitForFirstConsumer StorageClass: the temp
// PVC binds only once the VMExport's exporter pod uses it, so nothing may wait for
// Bound before the VMExport exists. Cleanup is the same.
func TestSnapshotPrepareWithWaitForFirstConsumer(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	f.wffc = true
	m := newTestCache(t, f, "")
	h := api(t, f, m, auth.Enforce)

	prepare(t, h, "admin", defaultOSImagesNS, "fedora")
	if got := waitDone(t, h, "fedora"); got.Phase != CachePhaseReady || readFile(t, m, "fedora.img") != "fedora image" {
		t.Fatalf("fedora: %+v", got)
	}
	if f.get("/api/v1/namespaces/"+defaultOSImagesNS+"/persistentvolumeclaims/"+tempPVCPrefix+"fedora") != nil ||
		f.get("/apis/export.kubevirt.io/v1beta1/namespaces/"+defaultOSImagesNS+"/virtualmachineexports/bmh-cache-fedora") != nil {
		t.Fatal("temp PVC or VMExport left behind")
	}
}

// The temporary PVC is restored in the volume mode the snapshot was taken in (its
// VolumeSnapshotContent's sourceVolumeMode): the provisioner refuses to change it.
// When the backend can't read the content it falls back to Block, and the
// provisioner's ProvisioningFailed event ends the prepare at once instead of after the
// export timeout.
func TestSnapshotRestoreKeepsTheVolumeMode(t *testing.T) {
	setup := func(t *testing.T) (*fakeCluster, http.Handler, *ImageCacheManager) {
		f := newFakeCluster(t)
		f.seedPlatform()
		f.seedImages(defaultOSImagesNS)
		f.grant(defaultOSImagesNS)
		f.put("/apis/snapshot.storage.k8s.io/v1/namespaces/"+defaultOSImagesNS+"/volumesnapshots/fedora-snap", obj{
			"spec":   obj{"volumeSnapshotClassName": "csi-snap"},
			"status": obj{"restoreSize": "1Gi", "boundVolumeSnapshotContentName": "snapcontent-fedora"},
		})
		f.put("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/snapcontent-fedora", obj{"spec": obj{"sourceVolumeMode": "Filesystem"}})
		m := newTestCache(t, f, "")
		return f, api(t, f, m, auth.Enforce), m
	}

	t.Run("Filesystem snapshot", func(t *testing.T) {
		_, h, m := setup(t)
		prepare(t, h, "admin", defaultOSImagesNS, "fedora")
		if got := waitDone(t, h, "fedora"); got.Phase != CachePhaseReady || readFile(t, m, "fedora.img") != "fedora image" {
			t.Fatalf("fedora: %+v", got)
		}
	})

	t.Run("content refused: the ClusterRole is out of date", func(t *testing.T) {
		f, h, _ := setup(t)
		f.mu.Lock()
		rules := f.rbac.clusterRoles[cacheRoleName]
		for i, r := range rules {
			var kept []string
			for _, res := range r.Resources {
				if res != "volumesnapshotcontents" {
					kept = append(kept, res)
				}
			}
			rules[i].Resources = kept
		}
		f.mu.Unlock()
		prepare(t, h, "admin", defaultOSImagesNS, "fedora")
		got := waitDone(t, h, "fedora")
		if got.Phase != CachePhaseError || !strings.Contains(got.Error, "ClusterRole "+cacheRoleName+" is missing or out of date (it may not get volumesnapshotcontents)") ||
			strings.Contains(got.Error, "oc create rolebinding") {
			t.Fatalf("fedora: %+v", got)
		}
		if n := f.count("persistentvolumeclaims"); n != 0 {
			t.Errorf("%d temp PVCs created", n)
		}
	})

	// Other ways of not knowing the mode: Block, as before.
	for name, content := range map[string]obj{"content missing": nil, "no sourceVolumeMode": {"spec": obj{}}} {
		t.Run(name+": Block", func(t *testing.T) {
			f, h, m := setup(t)
			contentPath := "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/snapcontent-fedora"
			f.mu.Lock()
			delete(f.objs, contentPath)
			f.mu.Unlock()
			if content != nil {
				f.put(contentPath, content)
			}
			prepare(t, h, "admin", defaultOSImagesNS, "fedora")
			if got := waitDone(t, h, "fedora"); got.Phase != CachePhaseReady || readFile(t, m, "fedora.img") != "fedora image" {
				t.Fatalf("fedora: %+v", got)
			}
		})
	}
}

// Only a ProvisioningFailed warning about this very PVC (by UID), while it is still
// Pending, with a message known to be final ends the wait: transient errors (CSI driver
// errors, a snapshot not bound yet, no target node), events about an earlier PVC of the
// same name, and old events of a PVC that has bound since don't.
func TestTempPVCFailureFromEvents(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.grant(defaultOSImagesNS)
	m := newTestCache(t, f, "")
	pvc := tempPVCPrefix + "fedora"
	pvcPath := "/api/v1/namespaces/" + defaultOSImagesNS + "/persistentvolumeclaims/" + pvc
	f.put(pvcPath, obj{"metadata": obj{"name": pvc}, "status": obj{"phase": "Pending"}})
	uid := fmt.Sprint(f.get(pvcPath)["metadata"].(obj)["uid"])
	event := func(name, uid, typ, msg string) {
		f.put("/api/v1/namespaces/"+defaultOSImagesNS+"/events/"+name, obj{
			"involvedObject": obj{"kind": "PersistentVolumeClaim", "name": pvc, "uid": uid},
			"reason":         "ProvisioningFailed", "type": typ, "message": msg,
		})
	}
	const final = `failed to provision volume with StorageClass "fast": requested volume size 1Gi is less than the size 2Gi for the source snapshot`
	for name, msg := range map[string]string{
		"rpc":         `failed to provision volume with StorageClass "fast": rpc error: code = Aborted desc = an operation with the given Volume ID pvc-1 already exists`,
		"not-bound":   `failed to provision volume with StorageClass "fast": error getting handle for DataSource Type VolumeSnapshot by Name fedora-snap: snapshot fedora-snap not bound`,
		"target-node": `failed to get target node: node "worker-0" not found`,
	} {
		event(name, uid, "Warning", msg)
	}
	event("earlier-pvc", "uid-of-an-earlier-pvc", "Warning", final)
	event("normal", uid, "Normal", final)
	if msg := m.tempPVCFailure(defaultOSImagesNS, pvc); msg != "" {
		t.Fatalf("failure reported: %s", msg)
	}
	event("final", uid, "Warning", final)
	if msg := m.tempPVCFailure(defaultOSImagesNS, pvc); msg != final {
		t.Fatalf("failure: %q, want %q", msg, final)
	}
	// The same PVC once it has bound: the old event no longer counts.
	pvcObj := f.get(pvcPath)
	f.mu.Lock()
	pvcObj["status"] = obj{"phase": "Bound"}
	f.mu.Unlock()
	if msg := m.tempPVCFailure(defaultOSImagesNS, pvc); msg != "" {
		t.Fatalf("failure reported for a bound PVC: %s", msg)
	}
	for msg, want := range map[string]bool{
		"requested volume ns/x modifies the mode of the source volume but does not have permission to do so": true,
		`storageclass.storage.k8s.io "fast" not found`:                                                       true,
		"error getting snapshot fedora-snap from api server: the server was unable to return a response":     false,
	} {
		if got := provisioningGivesUp(msg); got != want {
			t.Errorf("provisioningGivesUp(%q) = %v", msg, got)
		}
	}
}

// A re-prepare keeps the old copy until the new one is complete, unless the cache has
// no room for both and removing the old copy makes enough. A download of known size
// that can't fit even then is refused before it starts, as a full cache.
func TestMakeRoomDropsTheOldCopyOnlyWhenThatHelps(t *testing.T) {
	m := &ImageCacheManager{cacheDir: t.TempDir()}
	img := filepath.Join(m.cacheDir, "fedora.img")
	const oldSize = 16 << 20
	os.WriteFile(img, bytes.Repeat([]byte{1}, oldSize), 0o644)
	os.WriteFile(img+".sha256sum", []byte("sum"), 0o644)
	os.WriteFile(metaPath(img), []byte("{}"), 0o644)
	free := func() int64 {
		var st syscall.Statfs_t
		if err := syscall.Statfs(m.cacheDir, &st); err != nil {
			t.Fatal(err)
		}
		return int64(st.Bavail) * int64(st.Bsize)
	}
	kept := func(want bool, when string) {
		t.Helper()
		for _, f := range []string{img, img + ".sha256sum", metaPath(img)} {
			if _, err := os.Stat(f); (err == nil) != want {
				t.Fatalf("%s: %s kept=%v, want %v", when, filepath.Base(f), err == nil, want)
			}
		}
	}

	for when, need := range map[string]int64{
		"room for both":                        1,
		"size unknown":                         -1,
		"not enough even without the old copy": free() + 2*oldSize,
	} {
		dropped, err := m.makeRoom(img, need)
		if dropped {
			t.Errorf("%s: reported the old copy dropped", when)
		}
		if tooBig := need > free(); tooBig != cacheFull(err) {
			t.Errorf("%s: error %v", when, err)
		}
		kept(true, when)
	}
	if dropped, err := m.makeRoom(img, free()+oldSize/2); !dropped || err != nil {
		t.Errorf("enough room without the old copy: dropped=%v, %v", dropped, err)
	}
	kept(false, "enough room without the old copy")
	// No old copy (a first prepare) and not enough room.
	if dropped, err := m.makeRoom(img, free()+oldSize); dropped || !cacheFull(err) {
		t.Errorf("no old copy, too big: dropped=%v, %v", dropped, err)
	}
}

// An image whose known size doesn't fit (not even without the old copy) isn't
// downloaded: the prepare fails at once as a full cache, nothing is written and the
// old copy stays.
func TestTooBigImageIsNotDownloaded(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	f.claimSize = 1 << 60
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "rhel9.img"), []byte("old rhel9"), 0o644)
	os.WriteFile(filepath.Join(dir, "rhel9.img.sha256sum"), []byte(sha("old rhel9")+"  rhel9.img\n"), 0o644)
	m := newTestCache(t, f, dir)
	h := api(t, f, m, auth.Enforce)

	prepare(t, h, "admin", defaultOSImagesNS, "rhel9")
	got := waitDone(t, h, "rhel9")
	if got.Phase != CachePhaseError || !strings.Contains(got.Error, "not started: the image is 1.0 EiB") || !strings.Contains(got.Error, "image-cache PVC is full") {
		t.Fatalf("rhel9: %+v", got)
	}
	if readFile(t, m, "rhel9.img") != "old rhel9" {
		t.Error("the old copy was not kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "rhel9.img.part")); !os.IsNotExist(err) {
		t.Error("a download file was written")
	}
	if n := f.downloadCount(); n != 1 {
		t.Errorf("%d downloads, want 1 (no retry)", n)
	}
}

// A full cache (ENOSPC; EDQUOT for a volume at its quota) and a download of unknown
// size: the old copy is removed and the download tried once more. Images cached by
// older releases are all out of date after an upgrade, so a full cache must not block
// re-preparing. When the size was known (and removing the old copy wasn't enough),
// the old copy stays. When it was removed and the prepare still fails, the error says
// to prepare again.
func TestRePrepareOnAFullCache(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full")
	}
	run := func(t *testing.T, setup func(f *fakeCluster)) (CachedImage, *fakeCluster, *ImageCacheManager) {
		f := newFakeCluster(t)
		f.seedPlatform()
		f.seedImages(defaultOSImagesNS)
		f.grant(defaultOSImagesNS)
		setup(f)
		dir := t.TempDir()
		// A copy from an older release (no metadata): out of date.
		os.WriteFile(filepath.Join(dir, "fedora.img"), []byte("old fedora"), 0o644)
		os.WriteFile(filepath.Join(dir, "fedora.img.sha256sum"), []byte(sha("old fedora")+"  fedora.img\n"), 0o644)
		m := newTestCache(t, f, dir)
		h := api(t, f, m, auth.Enforce)
		// The first write of the download fails with ENOSPC.
		if err := os.Symlink("/dev/full", filepath.Join(dir, "fedora.img.part")); err != nil {
			t.Fatal(err)
		}
		prepare(t, h, "admin", defaultOSImagesNS, "fedora")
		return waitDone(t, h, "fedora"), f, m
	}

	t.Run("size unknown: retried without the old copy", func(t *testing.T) {
		got, f, m := run(t, func(f *fakeCluster) { f.unknownSize = true })
		if got.Phase != CachePhaseReady || got.SHA256 != sha("fedora image") || readFile(t, m, "fedora.img") != "fedora image" {
			t.Fatalf("fedora: %+v", got)
		}
		if n := f.downloadCount(); n != 2 {
			t.Errorf("%d downloads, want 2 (one retry)", n)
		}
	})

	t.Run("old copy removed, then the prepare fails", func(t *testing.T) {
		got, _, m := run(t, func(f *fakeCluster) { f.unknownSize, f.failAfter = true, 1 })
		if got.Phase != CachePhaseError || !strings.Contains(got.Error, "the previous copy was removed to make room; prepare again") {
			t.Fatalf("fedora: %+v", got)
		}
		if _, err := os.Stat(filepath.Join(m.cacheDir, "fedora.img")); !os.IsNotExist(err) {
			t.Error("the old copy is still there")
		}
	})

	t.Run("size known: the old copy stays", func(t *testing.T) {
		got, f, m := run(t, func(*fakeCluster) {})
		if got.Phase != CachePhaseError || !strings.Contains(got.Error, "image-cache PVC is full") || strings.Contains(got.Error, "prepare again") {
			t.Fatalf("fedora: %+v", got)
		}
		if readFile(t, m, "fedora.img") != "old fedora" || f.downloadCount() != 1 {
			t.Errorf("old copy %q, %d downloads", readFile(t, m, "fedora.img"), f.downloadCount())
		}
	})
}

func TestCacheFullIncludesQuota(t *testing.T) {
	for err, want := range map[error]bool{
		fmt.Errorf("write: %w", &os.PathError{Op: "write", Err: syscall.ENOSPC}): true,
		fmt.Errorf("write: %w", &os.PathError{Op: "write", Err: syscall.EDQUOT}): true,
		fmt.Errorf("write: %w", &os.PathError{Op: "write", Err: syscall.EIO}):    false,
	} {
		if got := cacheFull(err); got != want {
			t.Errorf("cacheFull(%v) = %v, want %v", err, got, want)
		}
	}
}

// Snapshot-backed sources get longer: the export waits for the PVC restore as well.
func TestSnapshotExportsWaitLonger(t *testing.T) {
	if got := exportTimeout(tempPVCPrefix + "fedora"); got != 15*time.Minute {
		t.Errorf("snapshot-backed: %v, want 15m", got)
	}
	if got := exportTimeout(""); got != 10*time.Minute {
		t.Errorf("PVC-backed: %v, want 10m", got)
	}
}

// M-BM-5: startup removes this service's leftover VMExports and temp PVCs, and only
// those.
func TestStartupRemovesLeftovers(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	pvcs := "/api/v1/namespaces/" + defaultOSImagesNS + "/persistentvolumeclaims/"
	exports := "/apis/export.kubevirt.io/v1beta1/namespaces/" + defaultOSImagesNS + "/virtualmachineexports/"
	ours := obj{"app.kubernetes.io/managed-by": "oct-baremetal", "baremetal-dashboard/temp-pvc": "true"}
	f.put(pvcs+"bmh-temp-rhel9", obj{"metadata": obj{"name": "bmh-temp-rhel9", "labels": ours}})
	f.put(pvcs+"bmh-temp-unlabelled", obj{"metadata": obj{"name": "bmh-temp-unlabelled"}})
	f.put(pvcs+"golden-disk", obj{"metadata": obj{"name": "golden-disk", "labels": ours}})
	f.put(pvcs+"bmh-temp-going", obj{"metadata": obj{"name": "bmh-temp-going", "labels": ours, "deletionTimestamp": "x"}})
	export := func(name string, labels obj) {
		f.created("virtualmachineexports", defaultOSImagesNS, exports+name, obj{"metadata": obj{"name": name, "labels": labels}, "spec": obj{"source": obj{"name": "rhel9-a"}}})
	}
	// A PVC-backed prepare stopped mid-export: its export serves the golden PVC.
	export("bmh-cache-rhel9", obj{"app.kubernetes.io/managed-by": "oct-baremetal"})
	export("bmh-cache-someone-else", nil)
	export("backup", obj{"app.kubernetes.io/managed-by": "oct-baremetal"})

	newTestCache(t, f, "")
	if f.get(pvcs+"bmh-temp-rhel9") != nil {
		t.Error("leftover temp PVC not removed")
	}
	if f.get(exports+"bmh-cache-rhel9") != nil || f.get("/api/v1/namespaces/"+defaultOSImagesNS+"/secrets/export-token-bmh-cache-rhel9") != nil {
		t.Error("leftover VMExport of a PVC-backed prepare (or its token) not removed")
	}
	for _, keep := range []string{pvcs + "bmh-temp-unlabelled", pvcs + "golden-disk", pvcs + "bmh-temp-going", pvcs + "rhel9-a", exports + "bmh-cache-someone-else", exports + "backup"} {
		if f.get(keep) == nil {
			t.Errorf("%s was removed", keep)
		}
	}
}

// A namespace this backend has no access to yet gets one quiet line at startup, not the
// API errors.
func TestStartupLogsOneLineWithoutAccess(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	newTestCache(t, f, "", "golden")
	out := buf.String()
	if strings.Count(out, "No image-export access in golden yet; leftover check skipped") != 1 || strings.Contains(out, "403") {
		t.Fatalf("startup log:\n%s", out)
	}
}

// When the VMExport list is refused (a ClusterRole older than this backend), startup
// still removes the temp PVCs and the export of each, by name.
func TestStartupCleanupWithoutTheExportList(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	f.seedImages(defaultOSImagesNS)
	f.grant(defaultOSImagesNS)
	f.mu.Lock()
	for i, r := range f.rbac.clusterRoles[exportRoleName] {
		if r.Resources[0] == "virtualmachineexports" {
			f.rbac.clusterRoles[exportRoleName][i].Verbs = []string{"get", "create", "delete"}
		}
	}
	f.mu.Unlock()
	pvc := "/api/v1/namespaces/" + defaultOSImagesNS + "/persistentvolumeclaims/" + tempPVCPrefix + "fedora"
	export := "/apis/export.kubevirt.io/v1beta1/namespaces/" + defaultOSImagesNS + "/virtualmachineexports/bmh-cache-fedora"
	f.put(pvc, obj{"metadata": obj{"name": tempPVCPrefix + "fedora", "labels": obj{"app.kubernetes.io/managed-by": "oct-baremetal", "baremetal-dashboard/temp-pvc": "true"}}, "status": obj{"phase": "Bound"}})
	f.created("virtualmachineexports", defaultOSImagesNS, export, obj{"metadata": obj{"name": "bmh-cache-fedora", "labels": obj{"app.kubernetes.io/managed-by": "oct-baremetal"}}, "spec": obj{"source": obj{"name": tempPVCPrefix + "fedora"}}})

	newTestCache(t, f, "")
	if f.get(export) != nil || f.get(pvc) != nil {
		t.Fatalf("left after startup: export=%v pvc=%v", f.get(export) != nil, f.get(pvc) != nil)
	}
}

// A restart mid-prepare leaves the temp PVC and the VMExport whose exporter pod mounts
// it, so the PVC can't go (pvc-protection) while the export lives. Startup removes
// both; a prepare removes the export before it re-creates the PVC (for a namespace
// the startup cleanup couldn't reach, or a PVC an earlier cleanup left Terminating).
// Either way the next prepare works instead of waiting for the export's 2 h TTL.
func TestRestartMidPrepareDoesNotBlockTheImage(t *testing.T) {
	pvc := "/api/v1/namespaces/" + defaultOSImagesNS + "/persistentvolumeclaims/" + tempPVCPrefix + "fedora"
	export := "/apis/export.kubevirt.io/v1beta1/namespaces/" + defaultOSImagesNS + "/virtualmachineexports/bmh-cache-fedora"
	leftovers := func(f *fakeCluster, terminating bool) {
		meta := obj{"name": tempPVCPrefix + "fedora", "labels": obj{"app.kubernetes.io/managed-by": "oct-baremetal", "baremetal-dashboard/temp-pvc": "true"}}
		if terminating {
			meta["deletionTimestamp"] = "earlier"
		}
		f.put(pvc, obj{"metadata": meta, "status": obj{"phase": "Bound"}})
		f.created("virtualmachineexports", defaultOSImagesNS, export, obj{"metadata": obj{"name": "bmh-cache-fedora", "labels": obj{"app.kubernetes.io/managed-by": "oct-baremetal"}}, "spec": obj{"source": obj{"name": tempPVCPrefix + "fedora"}}})
	}
	prepareFedora := func(t *testing.T, f *fakeCluster, m *ImageCacheManager) {
		h := api(t, f, m, auth.Enforce)
		prepare(t, h, "admin", defaultOSImagesNS, "fedora")
		if got := waitDone(t, h, "fedora"); got.Phase != CachePhaseReady || readFile(t, m, "fedora.img") != "fedora image" {
			t.Fatalf("fedora: %+v", got)
		}
	}

	for _, terminating := range []bool{false, true} {
		t.Run(fmt.Sprintf("startup cleanup, PVC terminating=%v", terminating), func(t *testing.T) {
			f := newFakeCluster(t)
			f.seedPlatform()
			f.seedImages(defaultOSImagesNS)
			f.grant(defaultOSImagesNS)
			leftovers(f, terminating)
			m := newTestCache(t, f, "")
			if f.get(export) != nil || f.get(pvc) != nil {
				t.Fatalf("left after startup: export=%v pvc=%v", f.get(export) != nil, f.get(pvc) != nil)
			}
			prepareFedora(t, f, m)
		})
	}

	t.Run("namespace granted after startup", func(t *testing.T) {
		f := newFakeCluster(t)
		f.seedPlatform()
		f.seedImages(defaultOSImagesNS)
		leftovers(f, true)
		m := newTestCache(t, f, "") // no access yet: the startup cleanup skips the namespace
		f.grant(defaultOSImagesNS)
		prepareFedora(t, f, m)
	})
}

// M-BM-7 (with M-BM-5): only finished images and checksums are served.
func TestServesOnlyFinishedImages(t *testing.T) {
	m := &ImageCacheManager{cacheDir: t.TempDir(), images: map[string]*CachedImage{}}
	for _, n := range []string{"a.img", "a.img.sha256sum", "a.img.part", "a.img.json", "notes.txt"} {
		os.WriteFile(filepath.Join(m.cacheDir, n), []byte("x"), 0o644)
	}
	h := imageMux(m)
	for n, want := range map[string]int{"a.img": 200, "a.img.sha256sum": 200, "a.img.part": 400, "a.img.json": 400, "notes.txt": 400} {
		if got := call(h, "GET", "/api/v1/image-cache/images/"+n, "", ""); got != want {
			t.Errorf("%s: %d, want %d", n, got, want)
		}
	}
}

// M-BM-3: the API client verifies the API server against the ServiceAccount CA.
func TestK8sClientVerifiesTheAPIServer(t *testing.T) {
	f := newFakeCluster(t)
	f.seedPlatform()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other CA"}, IsCA: true,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	otherCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tokenFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenFile, []byte("sa"), 0o600)
	kc, err := kubeclient.New(f.srv.URL, otherCA, tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewK8sClient(kc).Get("/apis/storage.k8s.io/v1/storageclasses/fast"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("an API server with an unknown certificate was accepted: %v", err)
	}
	if _, err := NewK8sClient(f.client()).Get("/apis/storage.k8s.io/v1/storageclasses/fast"); err != nil {
		t.Fatalf("with the right CA: %v", err)
	}
}

func TestCacheMetaRoundTrip(t *testing.T) {
	src := ImageSource{Kind: "pvc", Name: "rhel9-a", UID: "u1"}
	data, _ := json.Marshal(cacheMeta{Namespace: "ns", DataSourceName: "rhel9", Source: &src})
	var back cacheMeta
	if err := json.Unmarshal(data, &back); err != nil || !back.Source.matches(src) {
		t.Fatalf("%s → %+v (%v)", data, back, err)
	}
	if (*ImageSource)(nil).matches(src) {
		t.Fatal("a missing source matched")
	}
}

// A download or checksum file is synced to disk and its close checked before it is
// renamed into place; a failure there fails the prepare instead of being ignored.
func TestSyncCloseReportsErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.img.part")
	if err := writeFileSync(path, []byte("data")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "data" {
		t.Fatalf("written: %q", b)
	}
	f, _ := os.Open(path)
	f.Close()
	if err := syncClose(f); err == nil {
		t.Fatal("a failed sync/close was not reported")
	}
}

// The download client makes one request; its connection is closed afterwards instead
// of staying open (idle) for good.
func TestDownloadClosesItsConnection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("image"))
	}))
	conns := startCountingConns(t, srv)
	hash, size, err := downloadAndHash(srv.URL, "token", filepath.Join(t.TempDir(), "x.img.part"), func(int64) error { return nil })
	if err != nil || size != 5 || hash != sha("image") {
		t.Fatalf("download: %v (%d bytes, %s)", err, size, hash)
	}
	waitNoConns(t, conns)
}
