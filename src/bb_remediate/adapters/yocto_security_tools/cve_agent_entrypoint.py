"""Register bb-remediate cve-agent backends before starting upstream."""

from cve_agent.__main__ import main as cve_agent_main
from cve_agent.backend import register_backend

from bb_remediate.adapters.yocto_security_tools.copilot_backend import (
    CopilotCveBackend,
)


def main() -> None:
    """Register the Copilot backend and delegate to cve-agent."""
    register_backend(CopilotCveBackend())
    cve_agent_main()


if __name__ == "__main__":
    main()
