# 0004 Deployment safety: checkpoint, stop, manual rollback

Status: accepted (2026-11-18)

## Decision

- Review the complete digest with `change --show`. Execution through `change --apply` requires the complete digest in the explicit `--confirm` flag.
- Per switch: record health (NVE peers, EVPN sessions, OSPF adjacencies, vPC peer); read the configuration and take an NX-OS checkpoint in one session; refuse if the fingerprint or any planned object changed; execute with go-netops `apply.Run` (journaled, one command at a time, never retried); verify the readback (satisfied and nothing else changed); compare health again.
- Waves: one canary leaf (outside any vPC pair when possible), then leaves per region with vPC peers in different waves, then borders and spines one at a time.
- A drifted, failed, uncertain, degraded or unsaved switch stops later waves. An operator can issue a separate `change --plan --save-plan --live --rollback-from EXECUTION_ID --switch IP` for the recorded native checkpoint. It has its own digest and reads back the pre-checkpoint fingerprint and adjacencies.
- Planning with `--save` binds startup persistence into the digest. Saving follows configuration and health verification.

## Consequences

A partial write leaves the switch uncertain; the operator decides between rollback and completion with full evidence, as go-netops requires.
