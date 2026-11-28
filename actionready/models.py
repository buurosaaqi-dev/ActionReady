from dataclasses import asdict, dataclass

@dataclass(frozen=True)
class Finding:
    rule: str
    level: str
    file: str
    location: str
    message: str
    guidance: str

@dataclass
class Report:
    workflows: int
    findings: list[Finding]
    incomplete: bool = False
    def to_dict(self):
        return {'schema_version': 1, 'workflows': self.workflows, 'incomplete': self.incomplete,
                'findings': [asdict(f) for f in self.findings]}

