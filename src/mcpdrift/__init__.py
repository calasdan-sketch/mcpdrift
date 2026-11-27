"""mcpdrift — pin MCP servers' tool surface, fail CI when it drifts."""

__version__ = "0.2.0"  # defined before the imports: client.py reads it

from .canon import build_surface, diff_surfaces  # noqa: E402
from .client import MCPError, fetch_surface  # noqa: E402

__all__ = ["build_surface", "diff_surfaces", "fetch_surface", "MCPError", "__version__"]
