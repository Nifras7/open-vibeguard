"""Copy-ready coding agent instruction presets for vibe-guard."""

AGENT_PRESETS = ("codex", "claude", "antigravity", "generic")

_CORE_WORKFLOW = """Run VibeGuard after making code changes:

```bash
vibe-guard scan . --format json --stdout
```

Follow this workflow:
1. Run VibeGuard after editing code (`vibe-guard scan . --format json --stdout`).
2. Review findings in changed files and confirm each one against the actual source code.
3. Fix verified issues within the requested task scope.
4. Rerun VibeGuard (`vibe-guard scan . --format json --stdout`) and run the project's relevant tests.
5. Summarize any remaining findings and clearly distinguish verified issues from heuristic signals (`"heuristic": true`)."""


def render_agent_guide(preset: str) -> str:
    """Return copy-ready instructions for the requested coding agent preset."""
    if preset == "codex":
        return (
            "# VibeGuard Instructions for Codex\n"
            "# Place this section in your repository's AGENTS.md file.\n\n"
            "## Code Quality & Security Check (VibeGuard)\n\n"
            + _CORE_WORKFLOW
            + "\n"
        )
    if preset == "claude":
        return (
            "# VibeGuard Instructions for Claude Code\n"
            "# Place this section in your repository's CLAUDE.md file.\n\n"
            "## Code Quality & Security Check (VibeGuard)\n\n"
            + _CORE_WORKFLOW
            + "\n"
        )
    if preset == "antigravity":
        return (
            "# VibeGuard Instructions for Antigravity\n"
            "# Paste this into your Antigravity workspace rules or custom instructions.\n\n"
            "## Code Quality & Security Check (VibeGuard)\n\n"
            + _CORE_WORKFLOW
            + "\n"
        )
    if preset == "generic":
        return (
            "# VibeGuard Instructions for Coding Agents\n"
            "# Paste this into your coding agent's system or project instructions.\n\n"
            "## Code Quality & Security Check (VibeGuard)\n\n"
            + _CORE_WORKFLOW
            + "\n"
        )
    raise ValueError(f"Unknown preset: {preset}")
