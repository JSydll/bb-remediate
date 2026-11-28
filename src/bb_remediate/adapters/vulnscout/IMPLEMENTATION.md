## Implementation concept

VulnScout should be wrapped as an external containerized CLI dependency, not imported as a Python library or pinned as a pip package.

### Architecture

- Pin VulnScout source and/or container image:
  - Recommended: `docker.io/sflinux/vulnscout:v0.25.1` or an immutable image digest.
  - Include Docker/Podman in the application host environment.
  - Give each worker a distinct `worker_id` and a private persistent cache,
    database, configuration, and results directory.
- Represent revisions as separate variants, such as `release-2026-11`; this prevents project-version mix-ups while retaining history.
- Always use explicit `--project` and `--variant` scope.

  VulnScout data persists in each host-mounted worker cache across jobs and
  container restarts:

  - Database: `/cache/vulnscout/vulnscout.db`
  - Configuration: mounted at `/etc/vulnscout/config.env`
  - Outputs: `/scan/outputs`
  - Enriched reports: `/scan/results`

  The adapter starts a disposable daemon container per job and reuses the
  selected worker's host cache. Its local Flask API serves on container loopback
  only; no host port is published. Do not mount one SQLite cache into multiple
  workers.

### Parallel assessment design

VulnScout’s built-in assessment queue and CLI are effectively serial:

- `assess` processes CVEs sequentially.
- The web queue has one action worker.
- Concurrent processes against one SQLite database are unsupported.

Use one worker per independent cache:

- A `VulnScoutWorker` instance represents one worker cache.
- Calls for the same `worker_id` are serialized across processes; different
  IDs use separate caches and can process different packages concurrently.
- Each package job sends its CVEs together to one CLI invocation, which
  processes them sequentially.
- Partition work by variant or CVE batch so workers do not overlap the same pending `(variant, package, CVE)` target.
- Each worker fetches its own assessment records through its private API and
  atomically saves the combined report in its results directory.

Worker caches persist their own assessment history. Aggregating worker
databases into a canonical database is a separate export/import operation and
must remain serial.

The custom image is built from `docker/vulnscout/Dockerfile` using
`make vulnscout-image`. Its upstream VulnScout base version is pinned in the
Dockerfile, and its tag follows the `bb_remediate` package version. The worker
helper is copied into the image at
`/opt/bb-remediate/vulnscout-worker.py`, so the host adapter does not depend on
the Python package installation path. Installing `bb_remediate` never invokes
Docker or builds an image.

The adapter invokes the image entrypoint directly. It does not invoke the
stock host launcher or require Docker-in-Docker. Because the API is accessed
from inside the worker, multiple workers need no host port allocation.

### Project setup

Create project and variant scope before assessing:

```bash
docker exec worker /scan/src/entrypoint.sh \
  --project product-a \
  --variant release-2026-11 \
  --add-spdx /imports/product.spdx.json
```

Import context in version `3.0` format:

```json
{
  "version": "3.0",
  "exported_at": "2026-11-26T00:00:00+00:00",
  "projects": [{
    "project_name": "product-a",
    "project_description": "Product purpose and security objectives.",
    "variants": [{
      "variant_name": "release-2026-11",
      "variant_description": "Product revision description.",
      "environment": "Deployment environment.",
      "other_info": "Evidence limitations.",
      "system": {
        "scope": "",
        "actors": "",
        "entry_points": "",
        "trust_boundaries": ""
      },
      "stride_model": {
        "components": [],
        "interactions": [],
        "threats": [],
        "risks": []
      },
      "files": []
    }]
  }]
}
```

Context requires an existing project and variant. Its STRIDE model must satisfy VulnScout validation. Import it with:

```bash
docker exec worker /scan/src/entrypoint.sh \
  --project product-a \
  --variant release-2026-11 \
  --retarget-context \
  --import-context /imports/context.json
```

Directory source evidence can be provisioned at:

```text
/cache/vulnscout/context-<sanitized-project>-<sanitized-variant>
```

The AI can inspect this source through bounded VulnScout MCP tools. It has no shell or arbitrary host-filesystem access.

### Assessment

Run one CVE per isolated CLI invocation or, for a single worker, repeat `--cve` arguments:

```bash
docker exec worker /scan/src/entrypoint.sh \
  --project product-a \
  --variant release-2026-11 \
  --ai-assess \
  --cve CVE-2024-3094 \
  --timeout 600 \
  --json
```

The result is an execution report containing:

- selected model and scope;
- one result per CVE;
- outcome;
- target-by-target `written` status;
- generated assessment IDs;
- reply text;
- usage/error information.

The report does not directly include the substantive relevance verdict or recommendation. Fetch each assessment with:

```text
GET /api/assessments/<assessment-id>
```

The assessment includes:

- `status`, such as `affected`, `not_affected`, or `under_investigation`;
- `justification`;
- `status_notes`;
- `impact_statement`;
- `workaround`;
- `responses`;
- exact variant/package targets.

The wrapper should merge CLI results with those fetched assessment objects before exporting its final JSON.

### Pre-assessment provider setup

Provider settings are stored in each worker's private config file and mounted
read-only at `/etc/vulnscout/config.env`:

```text
AI_PROVIDER=openai
AI_AUTH_CREDENTIALS='secret-value'
AI_MODEL=gpt-5
AI_BASE_URL=
```

Supported providers are `github`, `openai`, `azure`, `anthropic`, and `local`. Azure and local providers require a base URL. Hosted URLs must use HTTPS. Local URLs must be loopback or a container-gateway address reachable from VulnScout.

The adapter provisions this file before starting a job container. It reads the
credential from the configured host environment variable; do not write the
secret into a checked-in config file or pass it as a command argument.

In production, fetch secrets from a secret manager and provide them through
the configured environment variable. The generated config file and worker
directories use owner-only permissions; credentials are never baked into the
image.

### Python wrapper

The adapter lifecycle is:

1. Prepare one `VulnScoutWorker` per worker ID; the ID selects its persistent
   private cache.
2. Before the first assessment, the worker imports `WorkflowConfig.sbom_path`
   to create the project and variant in its VulnScout database. It then imports
   `WorkflowConfig.product_context` as-is. The JSON file is mounted read-only
   and is not generated or rewritten by the adapter; VulnScout retargets its
   context to the configured project and variant. The SBOM and context are
   re-imported if their contents, project scope, or worker image version
   changes. Reuse the same worker ID to reuse this state.
3. Call `run_assessment()` once per package, passing that package's CVEs in
   sequence and requesting JSON output. This call seeds the database before
   starting the API or invoking the AI assessment.
4. The adapter starts the worker-local API, runs the CLI, fetches the generated
   assessment objects, and atomically persists the combined JSON result.
5. Different worker IDs may run concurrently; one ID is serialized so its
   SQLite database is never shared by concurrent jobs.

```python
from bb_remediate.adapters.vulnscout.vulnscout_worker import VulnScoutWorker

worker = VulnScoutWorker(config, worker_id="package-worker-1")
result = worker.run_assessment(
    ["--ai-assess", "--cve", "CVE-2024-1234", "--cve", "CVE-2024-5678", "--json"],
    result_name="package-a.json",
)
# result.report, result.assessments, and result.result_file are available to
# bb_remediate; the JSON is also persisted below the worker's results directory.
```

Use one cache per worker, a pinned image or digest, explicit product/revision
scope, and no concurrent access to any shared SQLite database. Worker history
aggregation or import into a canonical database remains a separate serial
operation.