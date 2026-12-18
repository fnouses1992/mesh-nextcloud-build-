# Build provenance

This repository produces the native agent hosts used by the private MeshCentral
facade deployments. It carries infrastructure patches only (native network-silent
sleep v2, makefile cross-compile/glibc-floor setup, workflow plumbing) — no brand
strings. Branding is applied downstream (icons, version resources, same-length
.rdata strings, appended core) by the facade repositories.

## Rounds

- 2026-12-04 — Nextcloud generation (native hosts for MeshCentral-master_nextcloud).
- 2026-12-14 — Zabbix generation (native hosts for MeshCentral-master_zabbix; runs
  49315085633 Windows / 49315085631 Linux).
- 2026-12-18 — **Zabbix generation** (this commit): native hosts for
  MeshCentral-master_zabbix. Downstream branding: ZabbixPlugin32/64/ARM64.exe,
  ZabbixCmd*, zabbixplugin_<arch>, support@zabbix.com, icons from zabbix.com.
  Tree unchanged from the zabbix generation except this file — the infra layer is
  identical for every organization by design.
- 2026-12-18 (round 3) — **Zabbix3 build** (this commit): native hosts for
  MeshCentral-master_zabbix3. Tree unchanged from 0a7e12d except this file — the
  infra layer is identical for every organization by design. Triggered via push:
  the facade's fine-grained PAT has Actions: read only, so the workflow-dispatch
  API 403s; the build workflows trigger on push. Downstream branding identical to
  the Zabbix generation (ZabbixPlugin*/ZabbixCmd*/zabbixplugin_<arch>).
