"""Conservative offline checks for the documented v0.0.3 lockfile schema."""
from dataclasses import dataclass, field
from pathlib import Path
import re
import yaml
from .parser import read_yaml

COMMIT = re.compile(r"sha1-[0-9a-fA-F]{40}\Z")

@dataclass
class Lockfile:
    workflows: dict = field(default_factory=dict)
    dependencies: dict = field(default_factory=dict)
    error: bool = False

    @classmethod
    def load(cls, path: Path):
        try:
            data = read_yaml(path)
            if not isinstance(data, dict) or data.get("version") != "v0.0.3":
                return cls(error=True)
            w, d = data.get("workflows"), data.get("dependencies")
            if not isinstance(w, dict) or not isinstance(d, dict):
                return cls(error=True)
            if any(not isinstance(k, str) or not isinstance(v, list) or
                   any(not isinstance(x, str) for x in v) for k, v in w.items()):
                return cls(error=True)
            if any(not isinstance(k, str) or not cls.valid_entry(k, v) for k, v in d.items()):
                return cls(error=True)
            if any(ref not in d for refs in w.values() for ref in refs):
                return cls(error=True)
            return cls(w, d)
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            return cls(error=True)

    @staticmethod
    def valid_entry(key, entry):
        if not isinstance(entry, dict) or "@" not in key:
            return False
        return (entry.get("ref") == key.rsplit("@", 1)[1]
                and isinstance(entry.get("commit"), str)
                and bool(COMMIT.fullmatch(entry["commit"]))
                and all(type(entry.get(k)) is int and entry[k] > 0 for k in ("owner_id", "repo_id")))

    def covers(self, workflow, reference):
        return (not self.error and reference in self.workflows.get(workflow, [])
                and reference in self.dependencies)
