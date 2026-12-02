# Redfish Discovery Service

A lightweight Go HTTP proxy that sits between the OpenShift console plugin frontend and BMC/iDRAC Redfish APIs. The frontend cannot call Redfish endpoints directly due to CORS and network isolation, so this service runs in-cluster.

## API

### POST /api/v1/discover

Queries a BMC via Redfish and returns aggregated system information (hardware model, NICs, storage, boot mode). The caller must be allowed to create BareMetalHosts in `namespace`.

**Request:**

```json
{
  "bmcAddress": "192.0.2.20",
  "username": "root",
  "password": "secret",
  "namespace": "openshift-machine-api"
}
```

**Response:** `model`, `manufacturer`, `serialNumber`, `cpuModel`, `cpuCores`, `ramGb`, `nics`, `storage`, `suggestedName`, `suggestedBootMac`, `bootMode`, `detectedDriver`, and `bmcAddress` (the Metal3 address, for example `idrac-virtualmedia://192.0.2.20/redfish/v1/Systems/System.Embedded.1`).

**Which addresses:** BMCs on private lab networks (RFC 1918) and routed networks work. Refused, checked on every connection after DNS resolution: loopback, link-local (`169.254.0.0/16` with the cloud metadata address, `fe80::/10`), the cluster's pod and service networks (from the cluster `Network` config), and the API server (`KUBERNETES_SERVICE_HOST` and the `Infrastructure` API URLs).

**Redirects** are followed only to the same BMC: HTTPS on the same port (443 when omitted), and the same host name or a name that resolves to the same address (for example from the BMC's IP address to its DNS name).

**Limits per discovery:** 2 MiB per Redfish response, the first 64 members of each collection (NICs, storage controllers, drives; 64 disks in total), and 4 minutes 30 seconds in total, so that the answer reaches the browser before the console's route gives up (after 5 minutes). If the time runs out while storage is being read, the answer has the disks found so far; before that, discovery fails.

**Accepted limits of the address check:**

- Node addresses (the machine network) are not refused. BMCs often share that network with the nodes, so refusing it would break discovery on many clusters. Someone allowed to discover can make the service open an HTTPS connection to a port on a node; unless a Redfish service answers there, they get only the "unreachable" answer.
- A 401 answer is reported as its own error (wrong username or password), so a caller can tell an address that asks for HTTP authentication from one that doesn't answer. Real BMCs need that answer.
- The "unreachable" answer is the same for a closed and a filtered port, but the time it takes is not: a refused connection is answered at once, a filtered port after the 10-second connect timeout.

**Errors** (502) say only one of: "could not reach a Redfish service at that address" (refused, timeout, TLS failure, not Redfish), "the BMC rejected the username or password", or, once the address has answered as a Redfish service, "the BMC answered, but discovery failed: …". The details are in the pod log.

### GET /healthz

Returns `200 OK` with `{"status": "ok"}`.

## Build & Run Locally

```bash
cd discovery-service

# Build
go build -o discovery-service .

# Run (HTTP only, no TLS certs needed; --http-api serves the API on HTTP for local testing)
./discovery-service --http-api
# Listening on :8080

# Test
curl -X POST http://localhost:8080/api/v1/discover \
  -H "Content-Type: application/json" \
  -d '{"bmcAddress":"192.0.2.20","username":"root","password":"secret","namespace":"openshift-machine-api"}'
```

## Container Build

```bash
podman build -t quay.io/openshift-community-tools/oct-baremetal-discovery:1.1.0-ocp4.22 -f Containerfile .
podman push quay.io/openshift-community-tools/oct-baremetal-discovery:1.1.0-ocp4.22
```

## Deploy to OpenShift

```bash
# PVC first so discovery-service can schedule. Omit storageClassName in the
# manifest to use the cluster default; set spec.storageClassName at create
# if you need a specific class (immutable after Bound).
oc apply -f deploy/image-cache-pvc.yaml
oc apply -f deploy/rbac.yaml
oc apply -f deploy/service.yaml
oc apply -f deploy/route.yaml
oc apply -f deploy/deployment.yaml
```

`rbac.yaml` grants cluster-wide reads only; image exports are allowed in the image namespaces by a RoleBinding there, created by the first image prepare with the preparing user's permissions (see the main [README](../README.md#install-image-cache)).

The service annotation `service.beta.openshift.io/serving-cert-secret-name` tells OpenShift's service-ca to generate a TLS certificate and mount it into the pod. The service listens on HTTPS (8443) for the API (through the console proxy) and on HTTP (8080) for image downloads and health probes only.

Never hardcode a lab StorageClass, VLAN, hostname, or similar in this service. The image-cache PVC class comes from Add / the cluster default; temp snapshot PVCs follow that class when the CSI driver matches.

## Configuration

## Configuration

| Flag | Default | Description |
|------|---------|-------------|
| `--http-port` | `8080` | HTTP listen port |
| `--http-api` | `false` | Also serve the API on the HTTP port. For local development only: in a cluster the HTTP port (published by the image-cache Route) serves only image files and `/healthz`. |
| `--https-port` | `8443` | HTTPS listen port |
| `--tls-cert` | `/var/run/secrets/tls/tls.crt` | TLS certificate path |
| `--tls-key` | `/var/run/secrets/tls/tls.key` | TLS key path |
