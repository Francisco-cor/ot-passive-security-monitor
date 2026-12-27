# Operational Runbooks & Maintenance Cadence (F5)

## Review Cadence & Ownership

| Artifact / Activity | Frequency | Primary Owner | Approver |
|---|---|---|---|
| Detection rules (`config/rules/*.yaml`) | Weekly | OT Security Analyst | OT Security Lead |
| Zone behavioral baselines (`ZoneBaseline`) | Monthly or post-commissioning | OT Security Analyst | Plant Controls Engineer |
| Approved asset registry (`config/registry_*.yaml` / G1) | Continuous / Monthly audit | Maintenance / Asset Owner | Plant Manager |
| Sensor OS, signed binary updates & NTP sync | Monthly (maintenance window) | OT Infrastructure Engineer | OT Security Lead |
| Topology / switch SPAN / TAP verification | On any network change | Plant Network Engineer | Controls Lead |

## Golden Rule in Industrial Operations

**Never block traffic inline or reboot a PLC based solely on a passive alert.** Always corroborate with the plant control room operator and engineering workstation logs before taking physical action.

See per-alert procedures in [`alert_runbooks.md`](alert_runbooks.md).
