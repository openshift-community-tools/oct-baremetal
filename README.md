# Bare Metal Hosts (OpenShift Community Tools)

**Community project. Not officially supported by Red Hat.**

Standalone OpenShift Console plugin for Metal3 BareMetalHost inventory, BMC Redfish register, and golden-image deploy.

- **Plugin ID:** `oct-baremetal`
- **Version:** `0.3.1`
- **Image:** `quay.io/<org>/oct-baremetal:0.3.1-ocp4.22` and `:0.3.1-ocp4.21` (`<semver>-ocp<major.minor>`; always publish both minors; aliases `:0.3.1` / `:4.22` may still exist)
- **Git branch:** `main` / `ocp-4.22` (one `ocp-X.Y` branch per OpenShift minor)

This folder may still be named `openshift-baremetal-dashboard`. The plugin ID is `oct-baremetal`. Existing clusters that installed `openshift-baremetal-dashboard` need a **reinstall**. This is **not** the Community Tools catalog; hubs live in [oct-storefront](https://github.com/openshift-community-tools/oct-storefront). Network Bond is [oct-network-bond](https://github.com/openshift-community-tools/oct-network-bond).

Validated on OpenShift **4.22** (PatternFly 6).

## Routes

- `/baremetal/nodes` — inventory
- `/baremetal/nodes/register` — register wizard
- `/baremetal/nodes/deploy/:ns/:name` — deploy

Open from **Community Tools → Compute** after the storefront and this plugin are enabled.

## Architecture

| Component | Description |
| --- | --- |
| Console plugin (`src/`, `console-extensions.json`) | Inventory, register wizard, and deploy page. Uses `useNavigate` from `react-router-dom-v5-compat` (React Router v6 bridge). |
| Plugin nginx (`Containerfile`, `deploy/`) | Serves webpack `dist/`. ConsolePlugin **oct-baremetal**. |
| Discovery service (`discovery-service/`) | Go proxy: BMC Redfish discover (`POST /api/v1/discover`), image-cache download/convert/serve for Ironic, and logging. HTTPS 8443 / HTTP 8080. |

## Pages

| Route | Module | What it does |
| --- | --- | --- |
| `/baremetal/nodes` | `BaremetalNodesPage` | Inventory of BareMetalHosts with status, BMC address, power state, provisioning. Buttons for Register and Deploy. |
| `/baremetal/nodes/register` | `RegisterWizardPage` | Four-step wizard: BMC Connection (Redfish discover) → Host Configuration → Network Configuration (NMState) → Review & Register (creates BMC Secret + BareMetalHost). |
| `/baremetal/nodes/deploy/:ns/:name` | `DeployPage` | OS image tiles from CDI DataSources, image-cache prepare, BMH provision with `spec.image`, cloud-init, and NMState network data. |

## Install (image cache)

Storefront **Add** applies the release's install bundle (`deploy/bundle.yaml` from 0.3.1 on), which **precreates** PVC `image-cache` (100Gi) before `discovery-service` so the pod can schedule. Omit `storageClassName` to use the cluster default StorageClass; the Add dialog can pick another class. Add also checks Metal3 `watchAllNamespaces` so BareMetal Operator reconciles hosts outside `openshift-machine-api`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): setup, `yarn verify`, testing on your own cluster, the project rules and what maintainers do at release.

Do **not** hardcode environment-specific values: StorageClass names, VLAN/CIDR/bond names, lab domains, node names, or cluster URLs. Those belong to the target cluster. Omit the field for the cluster default, read the live object, or use the value chosen at storefront **Add**. The rule: [guide, 8.6](https://github.com/openshift-community-tools/oct-storefront/blob/main/docs/extension-standard.md#86-no-environment-hardcoding).

Documented `oc apply` (cluster-admin; do not apply unless asked):

```bash
oc apply -f discovery-service/deploy/image-cache-pvc.yaml
oc apply -f discovery-service/deploy/route.yaml
oc apply -f discovery-service/deploy/rbac.yaml
oc apply -f discovery-service/deploy/service.yaml
oc apply -f discovery-service/deploy/deployment.yaml
oc apply -f discovery-service/deploy/networkpolicy.yaml
oc apply -f deploy/networkpolicy.yaml
```

**Permissions of discovery-service** (`discovery-service/deploy/rbac.yaml`):

- **Cluster-wide, read only:** StorageClasses, VolumeSnapshotClasses and VolumeSnapshotContents (get: the volume mode a golden image's snapshot was taken in), and the cluster `Network` and `Infrastructure` config (discovery refuses BMC addresses inside the cluster).
- **Its own namespace:** the `image-cache` PVC and Route (get).
- **Image namespaces only** (`IMAGE_NAMESPACES`, default `openshift-virtualization-os-images`): ClusterRole `discovery-service-image-export` (DataSources, VolumeSnapshots, temporary PVCs and VirtualMachineExports, the export token Secret, and events, to report why a temporary PVC can't be provisioned). It is bound by a RoleBinding in each image namespace, which the bundle doesn't contain: that namespace exists only with OpenShift Virtualization, and a RoleBinding in a missing namespace would make the install fail. Each **Prepare image** first asks the API server whether discovery-service holds every rule of that ClusterRole in the namespace (being able to read DataSources there proves nothing: OpenShift Virtualization lets every account read them). If one is missing, the prepare creates the RoleBinding with the preparing user's own permissions, so it works for a cluster admin. Anyone else gets a message with the command for an admin to run:

  ```bash
  oc create rolebinding discovery-service-image-export -n openshift-virtualization-os-images \
    --clusterrole=discovery-service-image-export --serviceaccount=oct-baremetal:discovery-service
  ```

  If a RoleBinding with that name already exists but refers to another role or subject, prepare stops with a message that gives the commands to replace it.

The plugin no longer has a ClusterRole (it never used one). On clusters that had an earlier release, the old one stays behind; it is harmless, and you can remove it with `oc delete clusterrolebinding oct-baremetal; oc delete clusterrole oct-baremetal`.

A missing `image-cache` PVC leaves discovery-service Pending; the console proxy then returns **502 Bad Gateway** on image prepare/cache.

## Upgrading

From Bare Metal **0.2.2 (discovery-service 1.2.1) or earlier**:

- **Images cached by an older release are prepared again once.** The cache now records which source each image was made from, so it can tell when a DataSource has moved to a newer image. Entries from older releases have no such record: they show as out of date, and the next **Prepare image** downloads them again. The old copy stays until the new one is complete. If the cache can't hold both copies, the old one is removed before the download, but only if that makes enough room. When the image size isn't known in advance and the download runs out of space, the old copy is removed and the download is tried once more. If a prepare fails after its old copy was removed, its error says so: prepare the image again. A cache that is full even without the old copy (out of space, or at its quota) keeps it, and the prepare fails with a message that the cache is full. When the image size is known, that is checked before the download starts, so a prepare that can't fit doesn't fill the cache for the others.
- **Maintainers: ship the new discovery-service image, the new bundle (its RBAC) and the plugin version bump together.** The new service needs the RBAC in `discovery-service/deploy/rbac.yaml` (in the storefront bundle). It also reports an out-of-date image with the phase `stale`, which plugin 0.2.2 doesn't know: its Deploy page would keep polling that image.

## Uninstall

Removing Bare Metal Hosts (storefront **Remove**, or deleting the bundle) leaves the `discovery-service-image-export` RoleBinding in each image namespace where an image was prepared, because the bundle doesn't contain it. Without the `discovery-service-image-export` ClusterRole it grants nothing, and a reinstall uses it again. To remove it:

```bash
oc delete rolebinding discovery-service-image-export -n openshift-virtualization-os-images
```

Repeat for every other namespace in `IMAGE_NAMESPACES`.

## Build

```bash
yarn install
yarn build
```

Discovery-service: see [discovery-service/README.md](discovery-service/README.md). Do not commit BMC passwords or cluster tokens.
