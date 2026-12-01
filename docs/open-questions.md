# Open questions

Unresolved decisions. Agents MUST NOT implement anything that depends on an open question without
asking first. When a question is resolved, write the answer into the relevant doc (with status
`Decided`) and delete it from this list.

| # | Question | Affects | Notes |
|---|---|---|---|
| 1 | Contact address for code of conduct reports. | [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md), [governance.md](community/governance.md) | The project has no domain or project-owned address yet; this stays open until one exists. It must not be a personal address. |
| 2 | Threat intelligence indicators (IOCs): no event kind or watch target exists for them. | [sources-catalog.md](product/sources-catalog.md), [exposure-monitoring.md](architecture/exposure-monitoring.md) | Two uses keep subscriber data on the instance: (a) mirror URLhaus and ThreatFox locally and match them against verified watched domains to warn that a subscriber's domain distributes malware; (b) use CVEs cited by OTX pulses or ThreatFox as an exploitation signal through an enricher. Decide the scope and the watch target (IP addresses are not a watch target today). |
| 3 | May victim organization names reported by a ransomware aggregator (e.g. ransomware.live) be stored and notified? | [sources-catalog.md](product/sources-catalog.md), [vision.md](product/vision.md) | The ethical boundaries allow breach and ransomware information only from public reporting and aggregators, but do not say whether victim names may be stored and notified. Until answered, ransomware victim sources are not implemented. |
