## Implementation concept

VulnScout should be wrapped as an external containerized CLI dependency, not imported as a Python library or pinned as a pip package.

### Architecture

- Pin VulnScout source and/or container image:
  - Recommended: `docker.io/sflinux/vulnscout:v0.25.1` or an immutable image digest.
  - Include Docker/Podman in the application host environment.
- Provide `vulnscout` on `PATH` as an absolute launcher path.
- Use one persistent VulnScout cache/database for normal operation.
- Represent revisions as separate variants, such as `release-2026-11`; this prevents project-version mix-ups while retaining history.
- Always use explicit `--project` and `--variant` scope.

VulnScout stores data in the host-mounted cache and persists across container restarts:

- Database: `/cache/vulnscout/vulnscout.db`
- Configuration: `config.env`
- Outputs: `.vulnscout/outputs`

Do not run multiple containers against the same SQLite cache. `stop` removes the container, not this persisted state.

### Parallel assessment design

VulnScout’s built-in assessment queue and CLI are effectively serial:

- `assess` processes CVEs sequentially.
- The web queue has one action worker.
- Concurrent processes against one SQLite database are unsupported.

Use one process per isolated VulnScout instance:

- Prefer separate worker hosts or containers.
- Give each worker its own cache, database, config, container name, and network/port.
- Partition work by variant or CVE batch so workers do not overlap the same pending `(variant, package, CVE)` target.
- Collect results and import/export them serially into the canonical persistent instance.

A worker may use an independent cache solely for isolation. If worker assessments must persist historically, export them with `export custom-data` and import them into the canonical database.

Do not start multiple stock-launcher containers on one host unless they use different host ports and cache directories. Its standard launcher publishes fixed port `7275`.

### Custom Docker image approach

A custom image can ship a copied launcher **and** pin dependencies, but it should not try to start Docker in Docker merely to invoke the stock launcher.

A better pattern is:

- Base image: the reviewed VulnScout image.
- Copy a reviewed `vulnscout` launcher into `/opt/vulnscout/bin/vulnscout`.
- Add an entrypoint that can serve one worker and expose an isolated cache.
- Mount `/cache/vulnscout`, `/scan/outputs`, and `config.env` as volumes.
- Run a separate container per logical assessment worker.

Example Dockerfile:

```dockerfile
FROM docker.io/sflinux/vulnscout:v0.25.1

COPY vulnscout /opt/vulnscout/bin/vulnscout
COPY worker-entrypoint.sh /usr/local/bin/vulnscout-worker
RUN chmod 0755 \
      /opt/vulnscout/bin/vulnscout \
      /usr/local/bin/vulnscout-worker
```

The stock launcher is mainly a Docker/Podman orchestrator. Inside another VulnScout container, it is not useful and will generally require access to the outer Docker socket. Instead, invoke the container’s own entrypoint directly:

```bash
docker exec worker /scan/src/entrypoint.sh \
  --project product-a \
  --variant release-2026-11 \
  --ai-assess \
  --cve CVE-2024-3094 \
  --json
```

Alternatively, run the stock entrypoint without a web server; this supports one isolated instance with no Docker socket requirement:

```bash
docker run --rm \
  -e FLASK_RUN_HOST=127.0.0.1 \
  -e FLASK_RUN_PORT=7275 \
  -v "$CACHE:/cache/vulnscout:Z" \
  -v "$OUTPUT:/scan/outputs:Z" \
  docker.io/sflinux/vulnscout:v0.25.1 \
  --project product-a \
  --variant release-2026-11 \
  --ai-assess \
  --cve CVE-2024-3094 \
  --json
```

The custom image should therefore:

- preserve `/scan/src/entrypoint.sh`;
- add application-specific setup scripts;
- use a fixed image digest;
- provide separate cache/outputs mounts per container;
- avoid mounting one SQLite database into multiple containers.

For Python orchestration, create and start workers through Docker/Podman SDK or subprocess, not by recursively calling the stock launcher.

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

The persistent provider settings belong in the cache’s private `config.env`:

```text
AI_PROVIDER=openai
AI_AUTH_CREDENTIALS='secret-value'
AI_MODEL=gpt-5
AI_BASE_URL=
```

Supported providers are `github`, `openai`, `azure`, `anthropic`, and `local`. Azure and local providers require a base URL. Hosted URLs must use HTTPS. Local URLs must be loopback or a container-gateway address reachable from VulnScout.

Provisioning should occur before container startup:

```bash
mkdir -p "$CACHE"
umask 077
cat > "$CACHE/config.env" <<EOF
FLASK_RUN_HOST=127.0.0.1
FLASK_RUN_PORT=7275
USER_UID=$(id -u)
USER_GID=$(id -g)
AI_PROVIDER=openai
AI_AUTH_CREDENTIALS='${AI_AUTH_CREDENTIALS}'
AI_MODEL=gpt-5
EOF
chmod 600 "$CACHE/config.env"
```

Avoid exposing credentials through shell history or command arguments. In production:

- fetch secrets from a secret manager;
- write a root-owned or application-owned `0600` config file;
- mount it through Docker or Kubernetes secret-backed volumes;
- never bake credentials into the image.

Restart/recreate the container after provider configuration changes. Provider credentials are read on startup and from persisted configuration; merely exporting host variables may not forward them.

### Python wrapper

The wrapper should:

1. Ensure Docker/Podman and a pinned image or custom image exist.
2. Create/start a dedicated worker container for the run or worker pool.
3. Import SBOM and context for the named revision.
4. Execute assessments against explicit project/variant/CVE scope.
5. Fetch generated assessment objects.
6. Merge verdict, rationale, and recommendation into the exported JSON.
7. Persist or export results.
8. Stop workers and retain only the canonical cache or explicitly requested artifacts.

```python
import json
import subprocess
from pathlib import Path

def assess(
    container: str,
    project: str,
    variant: str,
    cve: str,
) -> dict:
    result = subprocess.run(
        [
            "docker", "exec", container,
            "/scan/src/entrypoint.sh",
            "--project", project,
            "--variant", variant,
            "--ai-assess",
            "--cve", cve,
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )

    if not result.stdout.strip():
        raise RuntimeError(result.stderr)

    report = json.loads(result.stdout)
    document = {
        "project": project,
        "variant": variant,
        "cve": cve,
        "exit_code": result.returncode,
        "generated_at": None,
        "report": report,
    }

    output = Path("output") / project / variant / f"{cve}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return document
```

The most reliable overall design is **one container per worker with one private cache**, a pinned image or digest, explicit product/revision scope, and no concurrent access to any shared SQLite database.