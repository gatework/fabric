# fabric design

## Operator model

```
Intent ─ Region (site) ── one Fabric
           ├─ Settings    ASN · anycast gateway MAC · replication · SVI MTU · ARP suppression
           ├─ Numbering   L2VNI = base + VLAN when a network omits its VNI
           ├─ Switch      name · mgmt · role (spine|leaf|border|oob) · vPC peer
           ├─ Tenant      VRF · L3VNI · core VLAN
           ├─ Network     VLAN · L2VNI · tenant · anycast gateway · inbound ACL · placement
           └─ Attachment  switch · port · access|trunk · networks
Baseline ─ default → role → region → role in region
           features · forbidden features · settings · NTP/syslog servers · exclusive servers
```

The intent is what the fabric should carry; the baseline is how every switch must look regardless of services. Observation (`device`) is what each switch is: a typed running configuration and its operational tables, each dimension tagged complete, partial, failed, unsupported or not requested.

## Packages

| Package | Responsibility |
|---|---|
| `fabric`, `device` | Validated intent and observed facts with independent coverage per dimension |
| `observation` | Read-only projection, assessment, capacity and overlay evidence for other modules |
| `review` | Offline planning and verification of two bounded additive repairs |
| `operator` | Environment-scoped operations, artifact isolation and pinned collection replay |
| `internal/fleet` | Inventory binding, selection and snapshot or live assembly |
| `internal/assure` | Checks, adoption, baselines, maintenance, path analysis and comparisons |
| `internal/provision`, `internal/numbering` | Requests applied to a private copy of intent and deterministic allocation |
| `internal/plan` | Desired objects, ordered changes, simulation, convergence, safety and impact |
| `internal/review` | Scope, peer evidence, governance, reviewed waves and durable plan storage |
| `internal/deploy` | Execution under leases, checkpoints, receipts and independent verification |
| `vendors/nxos` | Device syntax, show parsers, configuration parsing, rendering and replay |
| `adapter/snapshot`, `adapter/netconnector` | Capture directories and device sessions respectively |
| `internal/bootstrap` | Application settings, credentials and explicit dialer assembly |
| `internal/cli`, `cmd/fabric` | Command arguments, text and JSON output, process exit |

See [ADR 0016](adr/0016-domain-and-review.md) for the supported Go contracts and migration steps. The import rules live in `architecture.yaml`.

## Pipelines

```text
collect   selected devices → bounded reads → captures and evidence receipts
observe   captures → device.Switch → coverage and issues for each dimension
check     regional fleet + intent + baseline → assessments and skipped rules
adopt     observations → draft intent and conflicts
assign    observations + request → proposed intent + concrete wiring + optional placements
plan      desired objects → ordered delta → simulation → command replay → impact and waves
apply     verify digest → check window and leases → preflight → checkpoint → write
          → readback and health → optional save → next wave
verify    execution record + receipts + current readback → independent findings
restore   original checkpoint receipt + observed target → separate reviewed single-device plan
```

A failed or uncertain switch stops later waves. vPC peers occupy separate waves. Spines run individually after leaves and borders. Only a reviewed `change --apply` can write a device.

## Rule catalog

Switch rules include evidence gaps; incomplete VNI segments; VNI used as L2 and L3; anycast SVI attributes; orphan SVIs; empty VRFs; unused BGP templates; undefined ACLs and route-maps; overlay residue on spines; NVE control plane; vPC domain options; anycast VTEP / PIP / virtual-rmac on vPC pairs; virtual peer-link TCAM; weak SNMP; NVE peers down; VNIs down; configured VNIs not operational; EVPN sessions down; sessions without prefixes; OSPF not full; vPC peer and consistency; port-channel members not bundled; duplicate or frozen MACs.

Fabric rules include VLAN→VNI mapping consensus; per-VNI gateway and VRF consensus; anycast gateway MAC; tenant L3VNI; VTEP reachability (each VTEP sees every other VTEP address); route-reflector sessions; duplicate router-ids and VTEP addresses; BGP template naming; intent drift (with candidate operations); baseline drift; regressions against the previous collection.

Every rule can be disabled, re-graded or tuned with a netops policy file (`--policy`).

## Day-2 operations (provisioning)

```
fabric network add | remove      distributed anycast gateway on every VTEP (or a subset)
fabric tenant add                tenant VRF with allocated L3VNI and core VLAN
fabric switch add | remove       leaf / border / spine on- and off-boarding, uplinks, vPC pairing
fabric switch day0               full configuration for a factory switch (POAP / console)
fabric assign                    preview server wiring, optionally extend declared networks
fabric port release              release the entire attachment
fabric port free                 assignable ports, quiet ones first
```

Resource commands preview by default. Use `--save --revision SHA256 --confirm PREVIEW_DIGEST --idempotency-key REQUEST_ID` after reviewing the preview. The confirmation binds the resolved intent file, snapshot, parsed request, allocation, target commands, effective owner and governance inputs. It cannot authorize a deployment. A proposed device change requires one explicit execution owner. Automatic port selection requires the preview's `--snapshot` when saving. An assignment must pass on every target. Adding a switch without an observation can produce a day-0 configuration. A targeted retirement with a supplied fleet must account for every affected switch. See [resource migration](resource-migration.md).

## Assure and govern

```
fabric status     health per switch and region: control-plane ratios, findings, 0-100 score (ADR 0009)
fabric locate     MAC/IP → attaching switch and port (vPC aware), remote VTEPs, anomalies
fabric topology   intent links vs CDP and both ends' config; leaf × spine matrix
fabric capacity   pools and per-switch scale (VLAN, ports, MAC, NVE peers, bundles)
fabric change --show EXECUTION_ID   recorded results, checkpoint receipts and health by wave
fabric change --verify EXECUTION_ID   read-only configuration and adjacency verification
```

Plans carry impact (VLANs, tenants, ports, vPCs, underlay, endpoints disturbed), a change record and a risk class; deploy passes the change gate first (ADR 0010). Performance method and numbers: ADR 0011.

The assurance pipeline includes `path`, `impact` and `diff`. Missing or partial evidence remains visible. A historical collection without historical cabling cannot prove a healthy cross-switch path. See the [module audit](module-audit.md) for the regression matrix.
