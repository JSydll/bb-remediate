# Implementation concept

## Overall description of desired behavior

VulnScout is used as an external, containerized assessment dependency rather
than a Python library or a pip-pinned service. Each assessment package runs
against an explicitly scoped product project and product variant, using a
private persistent worker cache and a pinned container image.

The adapter maintains a bounded worker pool. Independent package assessments
lease separate workers and run in parallel, while CVEs within one package are
processed in one serial VulnScout CLI invocation. Workers never share a SQLite
database and are returned to the pool after success or failure.

A worker provisions the SBOM and product context for its project and variant,
runs assessment, queries the worker-local API for the resulting assessment
records, and saves one combined JSON result. Assessment status, justification,
notes, workaround, responses, and impact data are mapped into remediation
records. The status distinguishes `affected`, `not_affected`, and
`under_investigation`; findings that are not affected or remain under
investigation retain their assessment history without selecting a remediation
strategy.

Provider credentials are read from the host environment and written only to
an owner-only, worker-local configuration. Remote provider use requires explicit
configuration and HTTPS; loopback and container-gateway endpoints are handled
separately. Worker history remains in private caches, and any database
aggregation is a serial export/import operation.

## To be implemented

- Package the pinned VulnScout image, worker helper, and container/runtime
  dependencies, including stable worker cache layout and ownership rules.
- Implement project and variant setup, SBOM/context import, re-import detection,
  and per-worker lock and pool behavior.
- Implement serial CLI assessment for each package, worker-local API lookup,
  atomic JSON persistence, and complete CLI execution result handling.
- Map VulnScout assessment IDs and fetched assessment objects into remediation
  records, including status, rationale, workaround, impact context, and
  malformed/incomplete-response errors.
- Select the initial remediation strategy from fixed-version evidence and
  enabled-strategy priority, then include it in the assessment record for
  human review.
- Implement provider configuration and credential handling, including supported
  providers, endpoints, secret environment variables, permissions, and remote
  endpoint consent.
- Integrate the worker pool with the assessment engine and define duplicate
  target, cache reuse, failure, retry, and cleanup behavior.
- Add focused tests using controlled container or mock workers, plus
  configuration and documentation for supported runtime setup.
