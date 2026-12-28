"""Tool adapter registry.

Adapters register themselves; profiles select which ones to run.
Only create an adapter after its integration is selected and scheduled
(plan.md), so the registry ships with adapters that are actually wired.
"""

from typing import Dict, List, Optional

from webscope.tools.base import ToolAdapter


class ToolRegistry:
    def __init__(self):
        self._adapters: Dict[str, ToolAdapter] = {}

    def register(self, adapter: ToolAdapter) -> None:
        if not adapter.name:
            raise ValueError("adapter must set a non-empty name")
        self._adapters[adapter.name] = adapter

    def get(self, name: str) -> ToolAdapter:
        try:
            return self._adapters[name]
        except KeyError:
            raise KeyError(f"no adapter registered for tool '{name}'")

    def names(self) -> List[str]:
        return sorted(self._adapters)

    def all(self) -> Dict[str, ToolAdapter]:
        return dict(self._adapters)

    def for_profile(self, profile_tools: List[str], config_tools: Optional[Dict] = None) -> List[ToolAdapter]:
        """Adapters to run for a profile, honouring enabled flags in config."""
        selected = []
        for name in profile_tools:
            adapter = self.get(name)
            if config_tools is not None:
                tool_cfg = config_tools.get(name)
                if isinstance(tool_cfg, dict) and tool_cfg.get("enabled", True) is False:
                    continue
            selected.append(adapter)
        return selected

    def missing_adapters(self, requested: List[str]) -> List[str]:
        return [name for name in requested if name not in self._adapters]
