package main

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/openshift-community-tools/oct-storefront/backend-security-kit/kubeclient"
)

// K8sClient makes the image cache's Kubernetes API calls with the pod's
// ServiceAccount. It is a thin layer over backend-security-kit's kubeclient, which
// verifies the API server against the ServiceAccount CA and re-reads the rotating
// token, and avoids pulling in client-go.
type K8sClient struct {
	kc *kubeclient.Client
}

func NewK8sClient(kc *kubeclient.Client) *K8sClient {
	return &K8sClient{kc: kc}
}

// Errors keep the kit's *kubeclient.StatusError, so callers can test the HTTP code
// with kubeclient.IsStatus.
func (c *K8sClient) do(method, path string, body interface{}) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.kc.DoAsServiceAccount(context.Background(), method, path, body, &out); err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return out, nil
}

func (c *K8sClient) Get(path string) (map[string]interface{}, error) {
	out, err := c.do(http.MethodGet, path, nil)
	if err != nil {
		log.Printf("[IMAGE-CACHE] K8s GET failed — %v", err)
	}
	return out, err
}

func (c *K8sClient) Create(path string, obj map[string]interface{}) (map[string]interface{}, error) {
	kind, _ := obj["kind"].(string)
	if meta, ok := obj["metadata"].(map[string]interface{}); ok {
		name, _ := meta["name"].(string)
		log.Printf("[IMAGE-CACHE] K8s CREATE — kind: %s, name: %s, path: %s", kind, name, path)
	}
	out, err := c.do(http.MethodPost, path, obj)
	if err != nil {
		log.Printf("[IMAGE-CACHE] K8s CREATE failed — %v", err)
	}
	return out, err
}

// CreateAsUser creates obj with the caller's own token, so the API server decides
// with the caller's permissions (never falls back to the ServiceAccount).
func (c *K8sClient) CreateAsUser(ctx context.Context, token, path string, obj map[string]interface{}) error {
	if err := c.kc.DoAsUser(ctx, http.MethodPost, path, token, obj, nil); err != nil {
		return fmt.Errorf("POST %s as the caller: %w", path, err)
	}
	return nil
}

// GetAsUser reads an object with the caller's own token.
func (c *K8sClient) GetAsUser(ctx context.Context, token, path string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.kc.DoAsUser(ctx, http.MethodGet, path, token, nil, &out); err != nil {
		return nil, fmt.Errorf("GET %s as the caller: %w", path, err)
	}
	return out, nil
}

// Allowed asks the API server whether this backend's ServiceAccount may do ra (a
// SelfSubjectAccessReview, which every authenticated account may create: Kubernetes
// binds ClusterRole system:basic-user to system:authenticated).
func (c *K8sClient) Allowed(ra kubeclient.ResourceAttributes) (bool, error) {
	review := map[string]interface{}{
		"apiVersion": "authorization.k8s.io/v1",
		"kind":       "SelfSubjectAccessReview",
		"spec":       map[string]interface{}{"resourceAttributes": ra},
	}
	var out struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	path := "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
	if err := c.kc.DoAsServiceAccount(context.Background(), http.MethodPost, path, review, &out); err != nil {
		return false, fmt.Errorf("POST %s: %w", path, err)
	}
	return out.Status.Allowed, nil
}

// Delete treats "not found" as success.
func (c *K8sClient) Delete(path string) error {
	log.Printf("[IMAGE-CACHE] K8s DELETE — path: %s", path)
	if _, err := c.do(http.MethodDelete, path, nil); err != nil && !kubeclient.IsStatus(err, http.StatusNotFound) {
		log.Printf("[IMAGE-CACHE] K8s DELETE failed — %v", err)
		return err
	}
	return nil
}
