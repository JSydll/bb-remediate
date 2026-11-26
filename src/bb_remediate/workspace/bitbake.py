from pathlib import Path


class Bitbake:
    """Adapter for BitBake image builds."""

    def build_image(self, workspace: Path, image_name: str) -> bool:
        """Build an image in a workspace.

        Args:
            workspace: Build workspace.
            image_name: Image target.

        Returns:
            ``True`` on success, otherwise ``False``.
        """