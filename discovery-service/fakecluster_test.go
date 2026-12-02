package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openshift-community-tools/oct-storefront/backend-security-kit/auth"
	"github.com/openshift-community-tools/oct-storefront/backend-security-kit/kubeclient"
	"gopkg.in/yaml.v3"
)

// fakeCluster is an in-memory Kubernetes API for the image cache and discovery tests.
// Every call made with the ServiceAccount token ("sa") is checked against the RBAC in
// deploy/rbac.yaml, plus RoleBindings created at runtime, so a test fails when the
// code makes a call the shipped RBAC doesn't allow. User tokens: "admin" may do
// anything (including granting), "operator" may create BareMetalHosts and read
// DataSources but not grant anything, "viewer" may only list BareMetalHosts.

type rbacRule struct {
	APIGroups     []string `yaml:"apiGroups"`
	Resources     []string `yaml:"resources"`
	Verbs         []string `yaml:"verbs"`
	ResourceNames []string `yaml:"resourceNames"`
}

type rbacModel struct {
	clusterRoles map[string][]rbacRule
	roles        map[string][]rbacRule // "ns/name"
	cluster      []string              // ClusterRoles bound cluster-wide to the ServiceAccount
	bindings     map[string][]string   // namespace → "ClusterRole/x" or "Role/x" bound there
}

const testSA = "oct-baremetal/discovery-service"

func loadRBAC(t *testing.T) *rbacModel {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("deploy", "rbac.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m := &rbacModel{clusterRoles: map[string][]rbacRule{}, roles: map[string][]rbacRule{}, bindings: map[string][]string{}}
	// Kubernetes binds ClusterRole system:basic-user to every authenticated account.
	m.clusterRoles["system:basic-user"] = []rbacRule{{APIGroups: []string{"authorization.k8s.io"}, Resources: []string{"selfsubjectaccessreviews", "selfsubjectrulesreviews"}, Verbs: []string{"create"}}}
	m.cluster = append(m.cluster, "system:basic-user")
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
			Rules   []rbacRule `yaml:"rules"`
			RoleRef struct {
				Kind string `yaml:"kind"`
				Name string `yaml:"name"`
			} `yaml:"roleRef"`
			Subjects []struct {
				Kind      string `yaml:"kind"`
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"subjects"`
		}
		if err := dec.Decode(&doc); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		toSA := false
		for _, s := range doc.Subjects {
			toSA = toSA || (s.Kind == "ServiceAccount" && s.Namespace+"/"+s.Name == testSA)
		}
		switch doc.Kind {
		case "ClusterRole":
			m.clusterRoles[doc.Metadata.Name] = doc.Rules
		case "Role":
			m.roles[doc.Metadata.Namespace+"/"+doc.Metadata.Name] = doc.Rules
		case "ClusterRoleBinding":
			if toSA {
				m.cluster = append(m.cluster, doc.RoleRef.Name)
			}
		case "RoleBinding":
			if toSA {
				m.bindings[doc.Metadata.Namespace] = append(m.bindings[doc.Metadata.Namespace], doc.RoleRef.Kind+"/"+doc.RoleRef.Name)
			}
		}
	}
	return m
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v || x == "*" {
			return true
		}
	}
	return false
}

// allows: Kubernetes RBAC for the ServiceAccount. resourceNames never match list or
// create (as in Kubernetes).
func (m *rbacModel) allows(verb, group, resource, ns, name string) bool {
	match := func(rules []rbacRule) bool {
		for _, r := range rules {
			if !has(r.APIGroups, group) || !has(r.Resources, resource) || !has(r.Verbs, verb) {
				continue
			}
			if len(r.ResourceNames) == 0 || (name != "" && verb != "list" && verb != "create" && has(r.ResourceNames, name)) {
				return true
			}
		}
		return false
	}
	for _, cr := range m.cluster {
		if match(m.clusterRoles[cr]) {
			return true
		}
	}
	if ns == "" {
		return false
	}
	for _, ref := range m.bindings[ns] {
		kind, roleName, _ := strings.Cut(ref, "/")
		rules := m.clusterRoles[roleName]
		if kind == "Role" {
			rules = m.roles[ns+"/"+roleName]
		}
		if match(rules) {
			return true
		}
	}
	return false
}

// parseAPIPath splits /api/v1/... and /apis/<group>/<version>/... paths.
func parseAPIPath(p string) (group, resource, ns, name string) {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	var rest []string
	if parts[0] == "api" {
		rest = parts[2:]
	} else {
		group, rest = parts[1], parts[3:]
	}
	if len(rest) > 2 && rest[0] == "namespaces" {
		ns, rest = rest[1], rest[2:]
	}
	resource = rest[0]
	if len(rest) > 1 {
		name = rest[1]
	}
	return
}

func verbFor(method, name string) string {
	switch method {
	case http.MethodPost:
		return "create"
	case http.MethodDelete:
		return "delete"
	case http.MethodGet:
		if name == "" {
			return "list"
		}
		return "get"
	}
	return strings.ToLower(method)
}

type obj = map[string]interface{}

// apiCall is one API call made with the ServiceAccount token.
type apiCall struct{ verb, group, resource, ns, name string }

func (c apiCall) String() string {
	return fmt.Sprintf("%s %s/%s ns=%s name=%s", c.verb, c.group, c.resource, c.ns, c.name)
}

type fakeCluster struct {
	t    *testing.T
	srv  *httptest.Server
	rbac *rbacModel
	ca   []byte

	mu      sync.Mutex
	objs    map[string]obj // item path → object
	saCalls map[apiCall]bool
	denied  []string
	creates map[string]int // "resource" → number of creates (ServiceAccount)
	uid     int
	// pvcFails: PVCs created by the ServiceAccount report a provisioning failure.
	pvcFails bool
	// wffc: PVCs created by the ServiceAccount stay Pending until a VMExport (whose
	// exporter pod is their first consumer) uses them (WaitForFirstConsumer).
	wffc bool

	// The VMExport server: serves exportData["ns/pvc"] for the PVC an export points to.
	exportSrv  *httptest.Server
	exportData map[string]string
	downloads  int
	// block, when set, holds every download until it is closed.
	block chan struct{}
	// unknownSize: downloads are sent without a Content-Length. failAfter > 0: the
	// downloads after that many fail (503).
	unknownSize bool
	failAfter   int
	// claimSize > 0: downloads announce that Content-Length (and send less).
	claimSize int64
	// pvcDeleteGate, when set, holds every PVC delete until it is closed; each held
	// delete first sends on pvcDeleteHeld.
	pvcDeleteGate chan struct{}
	pvcDeleteHeld chan struct{}
}

func newFakeCluster(t *testing.T) *fakeCluster {
	t.Helper()
	f := &fakeCluster{t: t, rbac: loadRBAC(t), objs: map[string]obj{}, saCalls: map[apiCall]bool{}, creates: map[string]int{}, exportData: map[string]string{}}
	f.srv = httptest.NewTLSServer(f)
	t.Cleanup(f.srv.Close)
	f.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw})
	f.exportSrv = httptest.NewTLSServer(http.HandlerFunc(f.serveExport))
	t.Cleanup(f.exportSrv.Close)
	return f
}

// client: a kit kubeclient for this fake, with the ServiceAccount token "sa".
func (f *fakeCluster) client() *kubeclient.Client {
	tokenFile := filepath.Join(f.t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("sa"), 0o600); err != nil {
		f.t.Fatal(err)
	}
	c, err := kubeclient.New(f.srv.URL, f.ca, tokenFile)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *fakeCluster) put(path string, o obj) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uid++
	meta, _ := o["metadata"].(obj)
	if meta == nil {
		meta = obj{}
		o["metadata"] = meta
	}
	meta["uid"] = fmt.Sprintf("uid-%d", f.uid)
	f.objs[path] = o
}

func (f *fakeCluster) get(path string) obj {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objs[path]
}

func (f *fakeCluster) count(resource string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates[resource]
}

// grant adds the image-export RoleBinding to a namespace, as an admin would.
func (f *fakeCluster) grant(ns string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rbac.bindings[ns] = append(f.rbac.bindings[ns], "ClusterRole/"+exportRoleName)
}

func (f *fakeCluster) downloadCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.downloads
}

func (f *fakeCluster) deniedCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.denied...)
}

func (f *fakeCluster) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.saCalls))
	for c := range f.saCalls {
		out = append(out, c.String())
	}
	sort.Strings(out)
	return out
}

func (f *fakeCluster) callList() []apiCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]apiCall, 0, len(f.saCalls))
	for c := range f.saCalls {
		out = append(out, c)
	}
	return out
}

// seedViewRole adds the Role OpenShift Virtualization ships in its image namespace
// (os-images.kubevirt.io:view, bound to system:authenticated and
// system:serviceaccounts): every account, this backend's included, may read
// DataSources, PVCs and VolumeSnapshots there, even without the image-export grant.
func (f *fakeCluster) seedViewRole(ns string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	read := []string{"get", "list", "watch"}
	f.rbac.roles[ns+"/os-images.kubevirt.io:view"] = []rbacRule{
		{APIGroups: []string{"cdi.kubevirt.io"}, Resources: []string{"datasources"}, Verbs: read},
		{APIGroups: []string{""}, Resources: []string{"persistentvolumeclaims"}, Verbs: read},
		{APIGroups: []string{"snapshot.storage.k8s.io"}, Resources: []string{"volumesnapshots"}, Verbs: read},
	}
	f.rbac.bindings[ns] = append(f.rbac.bindings[ns], "Role/os-images.kubevirt.io:view")
}

func writeStatus(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(obj{"kind": "Status", "code": code, "message": msg})
}

// fieldsMatch: a field selector of dotted paths ("involvedObject.uid=x,reason=y").
func fieldsMatch(o obj, selector string) bool {
	if selector == "" {
		return true
	}
	for _, term := range strings.Split(selector, ",") {
		k, v, _ := strings.Cut(term, "=")
		var cur interface{} = o
		for _, part := range strings.Split(k, ".") {
			m, _ := cur.(obj)
			cur = m[part]
		}
		if got, _ := cur.(string); got != v {
			return false
		}
	}
	return true
}

func labelsMatch(o obj, selector string) bool {
	if selector == "" {
		return true
	}
	meta, _ := o["metadata"].(obj)
	labels, _ := meta["labels"].(obj)
	for _, term := range strings.Split(selector, ",") {
		k, v, _ := strings.Cut(term, "=")
		if got, _ := labels[k].(string); got != v {
			return false
		}
	}
	return true
}

func (f *fakeCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	var body obj
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	group, resource, ns, name := parseAPIPath(r.URL.Path)
	verb := verbFor(r.Method, name)
	call := apiCall{verb, group, resource, ns, name}

	switch tok {
	case "sa":
		f.mu.Lock()
		ok := f.rbac.allows(verb, group, resource, ns, name)
		if ok {
			f.saCalls[call] = true
			if verb == "create" {
				f.creates[resource]++
			}
		} else {
			f.denied = append(f.denied, call.String())
		}
		f.mu.Unlock()
		if !ok {
			writeStatus(w, 403, fmt.Sprintf("%s is forbidden: User \"system:serviceaccount:%s\" cannot %s", resource, testSA, verb))
			return
		}
		if resource == "selfsubjectaccessreviews" {
			spec, _ := body["spec"].(obj)
			ra, _ := spec["resourceAttributes"].(obj)
			str := func(k string) string { s, _ := ra[k].(string); return s }
			f.mu.Lock()
			allowed := f.rbac.allows(str("verb"), str("group"), str("resource"), str("namespace"), str("name"))
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(obj{"status": obj{"allowed": allowed}})
			return
		}
	case "admin", "operator", "viewer":
		f.serveUser(w, r, tok, resource, ns, name, body)
		return
	default:
		writeStatus(w, 401, "Unauthorized")
		return
	}

	path := r.URL.Path
	switch r.Method {
	case http.MethodGet:
		if name == "" {
			f.mu.Lock()
			items := []interface{}{}
			for p, o := range f.objs {
				if strings.HasPrefix(p, path+"/") && !strings.Contains(strings.TrimPrefix(p, path+"/"), "/") &&
					labelsMatch(o, r.URL.Query().Get("labelSelector")) && fieldsMatch(o, r.URL.Query().Get("fieldSelector")) {
					items = append(items, o)
				}
			}
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(obj{"items": items})
			return
		}
		o := f.get(path)
		if o == nil {
			writeStatus(w, 404, resource+" "+name+" not found")
			return
		}
		f.mu.Lock()
		data, _ := json.Marshal(o)
		f.mu.Unlock()
		_, _ = w.Write(data)
	case http.MethodPost:
		meta, _ := body["metadata"].(obj)
		item := path + "/" + fmt.Sprint(meta["name"])
		if f.get(item) != nil {
			writeStatus(w, 409, resource+" already exists")
			return
		}
		f.created(resource, ns, item, body)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(body)
	case http.MethodDelete:
		if resource == "persistentvolumeclaims" && f.pvcDeleteGate != nil {
			f.pvcDeleteHeld <- struct{}{}
			<-f.pvcDeleteGate
		}
		if f.get(path) == nil {
			writeStatus(w, 404, resource+" "+name+" not found")
			return
		}
		f.remove(resource, ns, name, path)
		_ = json.NewEncoder(w).Encode(obj{"kind": "Status", "status": "Success"})
	}
}

func exportSource(o obj) string {
	spec, _ := o["spec"].(obj)
	source, _ := spec["source"].(obj)
	name, _ := source["name"].(string)
	return name
}

// remove deletes an object, with pvc-protection: a PVC that a VMExport's exporter pod
// still mounts only gets a deletionTimestamp (Terminating), and goes when that
// VMExport is deleted. A VMExport's token Secret is owned by it and goes with it.
func (f *fakeCluster) remove(resource, ns, name, path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	exports := fmt.Sprintf("/apis/export.kubevirt.io/v1beta1/namespaces/%s/virtualmachineexports/", ns)
	pvcs := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/", ns)
	switch resource {
	case "persistentvolumeclaims":
		for p, o := range f.objs {
			if strings.HasPrefix(p, exports) && exportSource(o) == name {
				// Replaced, not changed in place: a list response may still hold the old map.
				pvc, meta := obj{}, obj{"deletionTimestamp": "now"}
				for k, v := range f.objs[path] {
					pvc[k] = v
				}
				old, _ := pvc["metadata"].(obj)
				for k, v := range old {
					meta[k] = v
				}
				pvc["metadata"] = meta
				f.objs[path] = pvc
				return
			}
		}
	case "virtualmachineexports":
		pvcPath := pvcs + exportSource(f.objs[path])
		if meta, _ := f.objs[pvcPath]["metadata"].(obj); meta["deletionTimestamp"] != nil {
			delete(f.objs, pvcPath)
		}
		delete(f.objs, fmt.Sprintf("/api/v1/namespaces/%s/secrets/export-token-%s", ns, name))
	}
	delete(f.objs, path)
}

// created stores a new object with what its controller would add.
func (f *fakeCluster) created(resource, ns, item string, o obj) {
	switch resource {
	case "persistentvolumeclaims":
		// A restore that changes the snapshot's volume mode stays Pending, with the
		// provisioner's ProvisioningFailed warning event.
		failure := f.volumeModeChange(ns, o)
		switch {
		case f.pvcFails:
			o["status"] = obj{"phase": "Pending", "conditions": []interface{}{obj{"type": "Provisioning", "message": "provisioning failed: no capacity"}}}
		case failure != "":
			o["status"] = obj{"phase": "Pending", "failed": true}
			f.put(item, o)
			meta, _ := o["metadata"].(obj)
			f.put(fmt.Sprintf("/api/v1/namespaces/%s/events/%s.provisioning", ns, meta["name"]), obj{
				"involvedObject": obj{"kind": "PersistentVolumeClaim", "name": meta["name"], "uid": meta["uid"]},
				"reason":         "ProvisioningFailed", "type": "Warning", "message": failure,
			})
			return
		case f.wffc:
			o["status"] = obj{"phase": "Pending"}
		default:
			o["status"] = obj{"phase": "Bound"}
		}
	case "virtualmachineexports":
		meta, _ := o["metadata"].(obj)
		secret := "export-token-" + fmt.Sprint(meta["name"])
		f.put(fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", ns, secret), obj{"data": obj{"token": base64.StdEncoding.EncodeToString([]byte("export-secret"))}})
		if !f.exporterPodRuns(ns, exportSource(o)) {
			o["status"] = obj{"phase": "Pending"}
			break
		}
		o["status"] = obj{
			"phase":          "Ready",
			"tokenSecretRef": secret,
			"links": obj{"internal": obj{"volumes": []interface{}{obj{"formats": []interface{}{
				obj{"format": "raw", "url": fmt.Sprintf("%s/%s/%s", f.exportSrv.URL, ns, exportSource(o))},
			}}}}},
		}
	}
	f.put(item, o)
}

// volumeModeChange: the CSI provisioner's error for a PVC restored from a snapshot
// whose content records another source volume mode ("" if none).
func (f *fakeCluster) volumeModeChange(ns string, pvc obj) string {
	spec, _ := pvc["spec"].(obj)
	ds, _ := spec["dataSource"].(obj)
	if ds["kind"] != "VolumeSnapshot" {
		return ""
	}
	snap := f.get(fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/namespaces/%s/volumesnapshots/%s", ns, ds["name"]))
	st, _ := snap["status"].(obj)
	content := f.get(fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/%s", st["boundVolumeSnapshotContentName"]))
	csp, _ := content["spec"].(obj)
	if src, _ := csp["sourceVolumeMode"].(string); src != "" && src != spec["volumeMode"] {
		meta, _ := pvc["metadata"].(obj)
		return fmt.Sprintf("failed to provision volume with StorageClass %q: error getting handle for DataSource Type VolumeSnapshot by Name %s: requested volume %s/%s modifies the mode of the source volume but does not have permission to do so. snapshot.storage.kubernetes.io/allow-volume-mode-change annotation is not present on snapshotcontent %s",
			spec["storageClassName"], ds["name"], ns, meta["name"], st["boundVolumeSnapshotContentName"])
	}
	return ""
}

// exporterPodRuns: an exporter pod can start when its PVC is bound. A Pending PVC of a
// WaitForFirstConsumer class binds now (the pod is its first consumer); one that
// failed to provision never does. (Seeded golden-image PVCs have no status.)
func (f *fakeCluster) exporterPodRuns(ns, pvcName string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/%s", ns, pvcName)
	pvc := f.objs[path]
	st, _ := pvc["status"].(obj)
	if st["phase"] != "Pending" {
		return true
	}
	if !f.wffc || st["conditions"] != nil || st["failed"] != nil {
		return false
	}
	bound := obj{}
	for k, v := range pvc {
		bound[k] = v
	}
	bound["status"] = obj{"phase": "Bound"}
	f.objs[path] = bound
	return true
}

func (f *fakeCluster) serveUser(w http.ResponseWriter, r *http.Request, tok, resource, ns, name string, body obj) {
	switch resource {
	case "selfsubjectaccessreviews":
		spec, _ := body["spec"].(obj)
		ra, _ := spec["resourceAttributes"].(obj)
		allowed := tok == "admin" || (ra["verb"] == "list" && ra["resource"] == "baremetalhosts") ||
			(tok == "operator" && (ra["resource"] == "baremetalhosts" || (ra["resource"] == "datasources" && ra["verb"] == "get")))
		_ = json.NewEncoder(w).Encode(obj{"status": obj{"allowed": allowed}})
	case "rolebindings":
		// Kubernetes only lets someone who holds the rules (or may bind the role) create
		// the binding; here that is the admin.
		if tok != "admin" {
			writeStatus(w, 403, "rolebindings.rbac.authorization.k8s.io is forbidden")
			return
		}
		if r.Method == http.MethodGet {
			o := f.get(r.URL.Path)
			if o == nil {
				writeStatus(w, 404, "rolebindings "+name+" not found")
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(o)
			return
		}
		meta, _ := body["metadata"].(obj)
		item := fmt.Sprintf("/apis/rbac.authorization.k8s.io/v1/namespaces/%s/rolebindings/%s", ns, meta["name"])
		if f.get(item) != nil {
			writeStatus(w, 409, "rolebindings already exists")
			return
		}
		roleRef, _ := body["roleRef"].(obj)
		subjects, _ := body["subjects"].([]interface{})
		subject, _ := subjects[0].(obj)
		if roleRef["kind"] != "ClusterRole" || fmt.Sprintf("%s/%s", subject["namespace"], subject["name"]) != testSA {
			writeStatus(w, 422, "unexpected RoleBinding")
			return
		}
		f.put(item, body)
		f.mu.Lock()
		f.rbac.bindings[ns] = append(f.rbac.bindings[ns], "ClusterRole/"+fmt.Sprint(roleRef["name"]))
		f.mu.Unlock()
		w.WriteHeader(201)
	default:
		writeStatus(w, 403, "forbidden")
	}
}

func (f *fakeCluster) serveExport(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("x-kubevirt-export-token") != "export-secret" {
		w.WriteHeader(401)
		return
	}
	f.mu.Lock()
	f.downloads++
	block, failed := f.block, f.failAfter > 0 && f.downloads > f.failAfter
	data, ok := f.exportData[strings.Trim(r.URL.Path, "/")]
	unknownSize, claimSize := f.unknownSize, f.claimSize
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	switch {
	case failed:
		w.WriteHeader(503)
		return
	case !ok:
		w.WriteHeader(404)
		return
	case unknownSize:
		w.(http.Flusher).Flush() // headers go out before the body: no Content-Length
	case claimSize > 0:
		w.Header().Set("Content-Length", fmt.Sprint(claimSize))
		w.(http.Flusher).Flush()
	}
	_, _ = io.WriteString(w, data)
}

// seedImages: the objects a cluster with OpenShift Virtualization has. DataSource
// rhel9 points to PVC rhel9-a, fedora to VolumeSnapshot fedora-snap. Its own image
// namespace also has the view Role (seedViewRole).
func (f *fakeCluster) seedImages(ns string) {
	if ns == defaultOSImagesNS {
		f.seedViewRole(ns)
	}
	f.put("/apis/cdi.kubevirt.io/v1beta1/namespaces/"+ns+"/datasources/rhel9", obj{"status": obj{"source": obj{"pvc": obj{"name": "rhel9-a", "namespace": ns}}}})
	f.put("/api/v1/namespaces/"+ns+"/persistentvolumeclaims/rhel9-a", obj{})
	f.exportData[ns+"/rhel9-a"] = "rhel9 image A"
	f.put("/apis/cdi.kubevirt.io/v1beta1/namespaces/"+ns+"/datasources/fedora", obj{"status": obj{"source": obj{"snapshot": obj{"name": "fedora-snap"}}}})
	f.put("/apis/snapshot.storage.k8s.io/v1/namespaces/"+ns+"/volumesnapshots/fedora-snap", obj{
		"spec":   obj{"volumeSnapshotClassName": "csi-snap"},
		"status": obj{"restoreSize": "1Gi"},
	})
	f.exportData[ns+"/"+tempPVCPrefix+"fedora"] = "fedora image"
}

// seedPlatform: cluster-scoped config and this backend's own namespace.
func (f *fakeCluster) seedPlatform() {
	f.put("/apis/snapshot.storage.k8s.io/v1/volumesnapshotclasses/csi-snap", obj{"driver": "csi.example"})
	// The Add class can't restore the snapshot (other CSI driver): the temp PVC gets a
	// matching class from the list.
	f.put("/apis/storage.k8s.io/v1/storageclasses/fast", obj{"metadata": obj{"name": "fast"}, "provisioner": "csi.example"})
	f.put("/apis/storage.k8s.io/v1/storageclasses/bulk", obj{"metadata": obj{"name": "bulk"}, "provisioner": "nfs.example"})
	f.put("/api/v1/namespaces/oct-baremetal/persistentvolumeclaims/image-cache", obj{"spec": obj{"storageClassName": "bulk"}})
	f.put("/apis/route.openshift.io/v1/namespaces/oct-baremetal/routes/image-cache", obj{"spec": obj{"host": "image-cache.apps.example.com"}})
	f.put("/apis/config.openshift.io/v1/networks/cluster", obj{"status": obj{
		"clusterNetwork": []interface{}{obj{"cidr": "10.128.0.0/14"}, obj{"cidr": "fd01::/48"}},
		"serviceNetwork": []interface{}{"172.30.0.0/16", "fd02::/112"},
	}})
	f.put("/apis/config.openshift.io/v1/infrastructures/cluster", obj{"status": obj{
		"apiServerURL":         "https://192.0.2.10:6443",
		"apiServerInternalURI": "https://192.0.2.11:6443",
	}})
}

// newTestCache starts an image cache against the fake, with a fresh cache directory
// unless dir is given.
func newTestCache(t *testing.T, f *fakeCluster, dir string, namespaces ...string) *ImageCacheManager {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	t.Setenv("IMAGE_CACHE_DIR", dir)
	t.Setenv("POD_NAMESPACE", "oct-baremetal")
	if len(namespaces) == 0 {
		namespaces = []string{defaultOSImagesNS}
	}
	m := NewImageCacheManager(NewK8sClient(f.client()), namespaces)
	m.poll = time.Millisecond
	m.cleanupLeftovers()
	return m
}

// api serves the routes the way main does: behind the permission table, so handlers
// get the caller's token.
func api(t *testing.T, f *fakeCluster, m *ImageCacheManager, mode auth.Mode) http.Handler {
	t.Helper()
	authz, err := auth.New(auth.Options{Extension: extension, Mode: mode, Client: f.client()}, apiRoutes(testDiscoverer(), m))
	if err != nil {
		t.Fatal(err)
	}
	return authz.Handler()
}

func callBody(h http.Handler, method, path, token, body string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func prepare(t *testing.T, h http.Handler, token, ns, ds string) (int, CachedImage) {
	t.Helper()
	code, body := callBody(h, "POST", "/api/v1/image-cache/prepare", token, fmt.Sprintf(`{"dataSourceName":%q,"namespace":%q}`, ds, ns))
	var img CachedImage
	_ = json.Unmarshal([]byte(body), &img)
	if code != 200 {
		img.Error = body // the decoded message, else the raw body
		var e struct{ Error string }
		if json.Unmarshal([]byte(body), &e) == nil && e.Error != "" {
			img.Error = e.Error
		}
	}
	return code, img
}

func status(t *testing.T, h http.Handler, name string) CachedImage {
	t.Helper()
	code, body := callBody(h, "GET", "/api/v1/image-cache/status/"+url.PathEscape(name), "viewer", "")
	var img CachedImage
	if err := json.Unmarshal([]byte(body), &img); err != nil || code != 200 {
		t.Fatalf("status %s: %d %s", name, code, body)
	}
	return img
}

// waitDone polls status until the entry is no longer being prepared.
func waitDone(t *testing.T, h http.Handler, name string) CachedImage {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		img := status(t, h, name)
		if !img.inProgress() {
			return img
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s still being prepared", name)
	return CachedImage{}
}

func readFile(t *testing.T, m *ImageCacheManager, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(m.cacheDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
