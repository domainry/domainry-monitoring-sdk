# Domainry Monitoring SDK

Deployment-neutral, typed contracts for Domainry monitoring.

- Every Runtime or Domainry module implements one `modulehost.Provider` and owns the meaning of its capacity, queue, dependency, SLO, and control signals.
- `modulehost.Host` is the target-side provider registry; `modulehost.CollectSnapshot` performs deterministic collection and isolates failed owners as `unknown`.
- `modulehost.Factory` opens the in-process Module topology.
- `remote.Client` is used by Domainry Monitor to pull protected target descriptors and snapshots.
- Unknown and stale values remain explicit; they are never converted into numeric zeroes.

Target pull configuration:

- `DOMAINRY_MONITORING_TARGET_ENDPOINT`: protected Runtime target base URL.
- `DOMAINRY_MONITORING_TARGET_TOKEN`: target bearer credential.
- `DOMAINRY_MONITORING_TARGET_TIMEOUT`: optional Go duration, default `10s`.

Runtime stores, credentials, raw errors, and business payloads are never exposed through the host contract. Only owner-produced typed observations cross the boundary.

## Package layout

- The root package is the stable Monitoring `Factory`, `Binding`, descriptor, and product HTTP contract entrypoint.
- `contract` contains the versioned observation envelope and strict validation rules.
- `modulehost` contains the provider registry and failure-isolated snapshot collector.
- `remote` contains the bounded, authenticated Monitor-side pull client.

The SDK intentionally has no public `persistence` package. Monitoring storage is an embedded-host capability, not a Runtime-consumable repository.

Run `go test ./...` before publishing an immutable SDK version.
