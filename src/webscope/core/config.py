import yaml
from pathlib import Path
from typing import Any, Dict, Optional

class ConfigManager:
    def __init__(self, config_path: Optional[str] = None):
        self.config_path = Path(config_path) if config_path else Path(__file__).parent.parent.parent.parent / "config" / "default.yaml"
        self.profiles_path = self.config_path.parent / "profiles.yaml"
        self.config = self._load_yaml(self.config_path)
        self.profiles = self._load_yaml(self.profiles_path)

    def _load_yaml(self, path: Path) -> Dict[str, Any]:
        if path.exists():
            with open(path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        return {}

    get = lambda self, key, default=None: self.config.get(key, default)
    get_profile = lambda self, name: self.profiles.get("profiles", {}).get(name)
