# AGENTS.md — Bare Metal Hosts (OCT extension)

This is **OpenShift Community Tools (OCT)**, a **community project**, not an official Red Hat supported product. Do not describe it as official Red Hat software.

This repository is the **Bare Metal Hosts** ConsolePlugin: inventory, register, and deploy. It is **not** the OCT storefront. Catalog hubs live in `oct-storefront`. Network Bond lives in `oct-network-bond`.

## How this module fits OCT

This repository is an OCT extension. Build and release it as the guide says: **[Building an OCT extension](https://github.com/openshift-community-tools/oct-storefront/blob/main/docs/extension-standard.md)** (oct-storefront `docs/extension-standard.md`). When this file and the guide disagree, the guide wins; fix this file. The exception: released identifiers on the do-not-break list below (routes, proxy aliases, ports, Service and ServiceAccount names) stay as they are, even where they differ from the guide's conventions.

- **Shape:** plugin plus a backend: the `discovery-service` (Go, `discovery-service/`) behind the console proxy, with its RBAC, the `image-cache` PVC and a Route that serves cached images to Ironic.
- **Catalog entry:** oct-storefront `catalog/tools/oct-baremetal.yaml`. After editing it, run `python3 scripts/gen-catalog.py` there; `catalog/community.yaml` is generated from the tool files and never edited by hand.
- **Current release model: module-owned bundle, since 0.3.1.** Each release publishes a digest-pinned `deploy/bundle.yaml`, rendered from `deploy/` and `discovery-service/deploy/`, at its `v<x.y.z>` tag, and the catalog rows pin it by `deployURL` and `deploySHA256`. A release needs a catalog pull request but no storefront release ("Releasing" below). The storefront's `catalog/deploy/oct-baremetal.yaml` is frozen at 0.3.0, which the older rows still install from: never regenerate it or bump its image.

## Identifiers

| | Value |
| --- | --- |
| Plugin ID / ConsolePlugin / `package.json` `consolePlugin.name` | **`oct-baremetal`** |
| Image | `quay.io/<org>/oct-baremetal:0.3.1-ocp4.22` (`<semver>-ocp<major.minor>`; optional aliases `:0.3.1` / `:4.22`) |
| i18n | `plugin__oct-baremetal` |
| Proxy | `/api/proxy/plugin/oct-baremetal/discovery-service` |

**Working tree:** this folder may still be named `openshift-baremetal-dashboard`. It can be renamed to `oct-baremetal` later. Do not delete this tree to “clean up.”

**Migration:** lab clusters that still run `openshift-baremetal-dashboard` must **reinstall** (remove the old ConsolePlugin from `spec.plugins`, delete the old namespace, apply the new manifests). Changing the plugin ID is a breaking install. Do not `oc apply` unless asked.

Display name is **Bare Metal Hosts**.

**Current version:** `0.3.1` (package.json / consolePlugin.version).

## Architecture (short)

| Piece | Role |
| --- | --- |
| Console dynamic plugin (`src/`, `console-extensions.json`) | Baremetal routes only. Kubernetes API via Console SDK. |
| Plugin nginx container (`Containerfile`, `deploy/`) | Serves webpack `dist/`. ConsolePlugin **oct-baremetal**. |
| Discovery service (`discovery-service/`) | In-cluster Go proxy for BMC Redfish discover and image-cache HTTP for Ironic. |

## Exposed modules

| Module | Route | Description |
| --- | --- | --- |
| `BaremetalNodesPage` | `/baremetal/nodes` | Inventory table of BareMetalHosts with status, BMC, power state, provisioning. Register and Deploy buttons. |
| `RegisterWizardPage` | `/baremetal/nodes/register` | Four-step PatternFly wizard: **BMC Connection** → **Host Configuration** → **Network Configuration** → **Review & Register**. |
| `DeployPage` | `/baremetal/nodes/deploy/:ns/:name` | OS image tiles from CDI DataSources/DataImportCrons, image-cache prepare, BMH provision with cloud-init and NMState network config. |

## Register wizard flow

1. **BMC Connection** — user enters BMC address and credentials; Discover POSTs to `/api/proxy/plugin/oct-baremetal/discovery-service/api/v1/discover`; Go service queries Redfish (`/redfish/v1/Systems`, NICs, storage) and returns model/CPU/RAM/NICs/disks plus suggested hostname, boot MAC, and Metal3 BMC address (`redfish`/`idrac`/etc.).
2. **Host Configuration** — name, boot MAC, BMC address (prefilled from discovery).
3. **Network Configuration** — optional NMState key-file content for pre-provisioning network.
4. **Review & Register** — creates BMC Secret, optional NMState Secret, and `BareMetalHost` CR.

## Deploy page flow

1. Loads the BMH for `:ns/:name` (parsed from `window.location.pathname`).
2. Lists CDI `DataSource`s and `DataImportCron`s as OS image tiles.
3. Can prepare PVC/registry images through the image-cache API (download, convert raw, serve HTTP).
4. On Deploy: patches BMH with `spec.image` (HTTP URL + sha256 checksum, `format: raw` when cached), sets `online: true`, optionally creates cloud-init `userData` and reuses preprovisioning network config as `networkData`.

## Dynamic StorageClass resolution

No StorageClass logic in the frontend. Discovery-service reads the `image-cache` PVC `spec.storageClassName` as the Add-chosen class; for temp snapshot-restore PVCs it keeps that class if the CSI driver matches, otherwise lists StorageClasses and prefers: kubevirt default virt class → cluster default → first matching provisioner. The temp PVC's volume mode is the snapshot's (`VolumeSnapshotContent` `spec.sourceVolumeMode`; Block when unknown). The PVC manifest omits `storageClassName` so the cluster default (or Add override) applies.

## OpenShift and extension versions

Two axes in the catalog: git tag **`v1.x.x`** (semver) and optional branch **`ocp-X.Y`** when PatternFly or APIs diverge. Image tags **always** `<semver>-ocp<major.minor>` (e.g. `0.3.1-ocp4.22`). Storefront Add installs the newest stable semver compatible with the cluster; Update is explicit; one ConsolePlugin name runs one version.

- Git: `main` tracks the newest supported minor (currently **4.22**). Optional `ocp-4.22`, `ocp-4.21`.
- Images: `oct-baremetal:0.3.1-ocp4.22` and `:0.3.1-ocp4.21`; discovery `oct-baremetal-discovery` with the same pair. **Always publish both** OpenShift minor tags (same digest if bits match). Never catalog `:0.3.1` unless that combined tag exists and is public.
- PatternFly 6 on 4.22; do not mix PF majors on one branch.

## Navigation (React Router v6 via v5-compat)

This plugin **does not** register the Community Tools section or hubs. Open inventory from the storefront Compute tile or:

- `/baremetal/nodes`
- `/baremetal/nodes/register`
- `/baremetal/nodes/deploy/:ns/:name`

All three pages import `useNavigate` from `react-router-dom-v5-compat` (^6.30.0, bridging v6 over the Console's v5 host). Inventory navigates to Register or Deploy; register/deploy cancel/success navigates back to inventory. Deploy reads `:ns/:name` via `window.location.pathname` (`parsePathParams`), not route params.

Do not add those paths as left-nav hrefs here.

## PatternFly 6

- Import from `@patternfly/react-core` ^6. Do **not** import PatternFly CSS.
- Prefix new CSS `bmh-`. Include `CommunityDisclaimer` on tool pages.
- Disclaimer title: “Community project. Not officially supported by Red Hat.”

## Discovery-service

- Proxy alias in `deploy/consoleplugin.yaml`: `discovery-service` (the only one; the plugin's nginx needs no proxy).
- Go service exposes `POST /api/v1/discover`, image-cache routes (`prepare`, `status`, `serve`), `POST /api/v1/log`, and `GET /healthz` over HTTPS 8443 / HTTP 8080.
- Frontend proxy: `/api/proxy/plugin/oct-baremetal/discovery-service`.
- `image-cache` PVC (100Gi) mounted at `/data/image-cache`; Recreate strategy because RWO. Cached OS images are served as HTTP for Ironic provisioning. Missing PVC → discovery-service Pending → console proxy 502.
- Do not log BMC passwords, kube tokens, or cloud-init secrets.
- **No environment-specific hardcoding.** Never put a lab StorageClass, VLAN, CIDR, hostname, or similar into code or install YAML. Omit the field (cluster default), read it from the cluster, or use what the admin chose at Add. See the guide's rule ([8.6](https://github.com/openshift-community-tools/oct-storefront/blob/main/docs/extension-standard.md#86-no-environment-hardcoding)).

## Companion images

The release bundle (`deploy/bundle.yaml`) references a sidecar image with its own independent version. When bumping either image, update its tag in the deploy YAML and this section.

| Image | Current version | Quay repo |
| --- | --- | --- |
| `oct-baremetal-discovery` | **1.3.0** | `quay.io/openshift-community-tools/oct-baremetal-discovery` |

The discovery-service version (`1.3.0`) is independent of the plugin version (`0.3.0`). Both are listed in the deploy bundle. Release 0.3.0 (discovery 1.3.0) ships the new discovery image, the bundle's new RBAC and the plugin version bump together (README, **Upgrading**). After rebuilding either image, update its tag in `deploy/deployment.yaml` or `discovery-service/deploy/deployment.yaml`; the next release's bundle pins it by digest (see "Releasing"). A release that doesn't change the discovery service keeps its published tag: 0.3.1 ships discovery 1.3.0 unchanged.

## Do-not-break list

Do **not** change unless you are deliberately migrating a live cluster:

- Baremetal routes listed above
- Inventory, register wizard, deploy, and discovery-service proxy behavior
- Plugin ID `oct-baremetal` (old ID `openshift-baremetal-dashboard` is retired)

## Catalog tile

Storefront `catalog/tools/oct-baremetal.yaml` (run `scripts/gen-catalog.py` after editing it): `metadata.name: oct-baremetal`, `consolePlugin: oct-baremetal`, `spec.href: /baremetal/nodes` (must match `console-extensions.json`), `spec.versions[]` with semver + `openshift` and a **public combined image tag that exists**.

## Add must go Ready

Storefront **Add** can succeed (Namespace, ConsolePlugin, `spec.plugins`) while the plugin never becomes Ready. **Open** then 404s (no bundle; typical ImagePullBackOff / unpublished catalog tag). Follow **oct-storefront** `docs/extension-standard.md`: publish the **combined** tag the catalog lists (`:0.3.1-ocp4.22`, not only `:4.22` or `:0.3.1`); keep images public (no pull secret); include every required PVC/volume/RBAC/Service in the bundle Add applies. This plugin **must** precreate PVC `image-cache` (100Gi) so `discovery-service` can schedule. Omit `storageClassName` for the cluster default; Add can pick a StorageClass (`communitytools.io/storage-class` or `spec.storageClassName`). Confirm the plugin **and** discovery-service Deployments are Running and `image-cache` is Bound before calling Add done.

Storefront **Add** also checks Metal3 `Provisioning/provisioning-configuration` `spec.watchAllNamespaces` and can patch `true` with the user’s console credentials. Inventory shows a warning if that field is missing/false and any host is outside `openshift-machine-api` (BareMetal Operator then only reconciles `openshift-machine-api`, so those hosts stay Unknown).

## Releasing

From 0.3.1 on, Bare Metal Hosts is a **module-owned release**: this repository publishes its own install bundle, `deploy/bundle.yaml`, at its `v<version>` tag, and the storefront catalog rows point at that commit. **A release needs no storefront release:** no storefront version bump, image or tag, only a catalog pull request with the new rows. The steps follow the guide, [3.7](https://github.com/openshift-community-tools/oct-storefront/blob/main/docs/extension-standard.md#37-release-images-bundle-tag-catalog-pull-request); the storefront side is in its AGENTS.md ("Module-owned bundles").

- **The bundle:** `deploy/bundle.yaml` is generated by the storefront's `scripts/render-module-bundle.sh` from `deploy/` and `discovery-service/deploy/`. It joins them in the order below and pins every container image to `tag@sha256` (the lookup is anonymous, so it also proves the images are public). Never edit it by hand: change the manifests and render again at the next release. Between releases it stays at the last release, while `deploy/` on `main` may move ahead.
- **The rows** (one per OpenShift minor) keep the plain combined tag in `image` and add `gitRef: v<version>`, `deployURL` (the raw GitHub URL of `deploy/bundle.yaml` at the 40-hex commit the tag names), `deploySHA256` (the file's sha256) and `minStorefront: "1.7.0"`. Both rows share the bundle, so the `-ocp4.21` and `-ocp4.22` plugin tags must be the same build (the render script refuses otherwise).
- **The storefront's copy is frozen:** its `catalog/deploy/oct-baremetal.yaml` stays at 0.3.0, which the older rows still install from. Never regenerate it or bump its image.
- **A published release never changes:** never move a tag and never change a published row; fix a mistake with a new version.
- **Module CI** (the `module-bundle` job in `.github/workflows/ci.yml`, the storefront's reusable `module-bundle.yml`; the guide's [4.1](https://github.com/openshift-community-tools/oct-storefront/blob/main/docs/extension-standard.md#41-without-a-cluster)): on every pull request it checks `deploy/` and `discovery-service/deploy/` against `spec.security` in the storefront's `catalog/tools/oct-baremetal.yaml` and the module rules, so a change beyond the declaration fails here, not in the catalog pull request. If the tool really needs more, widen `spec.security` in a storefront catalog pull request first, then rerun. On a `v*` tag it also checks the release bundle (committed, pinned, public, the tag's version, no drift from its sources) and puts its sha256 and the catalog rows in the job summary. Locally, from a storefront checkout: `yarn check-module --tool oct-baremetal --module <this repository> <the files in the render order below>` (add `--tag v<x.y.z>` with the tag checked out). The job lists those files as `sources`, in the render order.

**Steps (maintainers):**

1. **Bump** the version: `package.json` in both places, the plugin image in `deploy/deployment.yaml`, and the `oct-baremetal-discovery` tag only when that image changes, README and this file.
2. **Publish images:** `oct-baremetal:<version>-ocp4.22` and `-ocp4.21` on one digest, public. Never overwrite a published tag. `oct-baremetal-discovery` is published only when its code changes; a release that doesn't change it keeps its published tag (never re-push it), and the render pins that tag by digest.
3. **Render** from a clean checkout (needs git, Python 3 with PyYAML and `skopeo`; no credentials), listing the manifests in this order every release:

   ```bash
   <storefront>/scripts/render-module-bundle.sh --tool oct-baremetal --version <x.y.z> \
     deploy/namespace.yaml deploy/service.yaml deploy/deployment.yaml deploy/consoleplugin.yaml \
     discovery-service/deploy/rbac.yaml discovery-service/deploy/service.yaml \
     discovery-service/deploy/image-cache-pvc.yaml discovery-service/deploy/route.yaml \
     discovery-service/deploy/deployment.yaml deploy/networkpolicy.yaml \
     discovery-service/deploy/networkpolicy.yaml
   ```

   It writes `deploy/bundle.yaml` and prints its sha256. It never builds, pushes, commits or tags.
4. **Commit** `deploy/bundle.yaml` alone, open a pull request and squash-merge it.
5. **Tag** `v<x.y.z>` (annotated) on the squash commit and push the tag. Never create a branch with that name. Module CI runs on the tag and must pass; its summary shows the sha256 and the rows.
6. **Render again** with the same command, with `main` checked out at that commit: it prints the two catalog rows.
7. **Catalog pull request** in the storefront, from the checkout you rendered with: add the rows at the top of `versions` in `catalog/tools/oct-baremetal.yaml` (keep the older rows), run `python3 scripts/gen-catalog.py`, `yarn security-check --strict --local-bundles`, `scripts/validate-catalog.sh` and `yarn verify` (guide, 3.7, step 7). Then a maintainer seeds the public API; clusters on storefront 1.7.0 or later see the release within their one-hour sync.

**Limits of the storefront's apply engine** for anything in the bundle: never change an existing binding's `roleRef` or a Deployment's selector, use only kinds the storefront can apply, and put nothing in a namespace a cluster may lack. On update the bundle wins, except for the guide's preserve list ([section 5](https://github.com/openshift-community-tools/oct-storefront/blob/main/docs/extension-standard.md#5-updating-an-existing-extension)); objects a release drops stay on clusters.

## Verify

```bash
yarn install
yarn verify   # ts-check, check-i18n, check-repo, build (same as CI)
```

`yarn check-i18n --fix` adds missing translation keys. Contributor workflow and the maintainer-only release steps: [CONTRIBUTING.md](CONTRIBUTING.md).
