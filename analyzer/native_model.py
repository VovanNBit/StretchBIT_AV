"""Versioned, evidence-bearing observation graph. No Rizin commands or rewrite API."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

from analyzer.native_profile import content_id

SCHEMA = "native-observation-v1"
KINDS = frozenset({
    "function", "block", "instruction", "variable", "type", "xref", "edge",
    "ir", "pcode-op", "pcode-value", "correlation", "text-span",
})
CONFIDENCE = frozenset({"reported", "inferred", "derived", "unknown"})


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def detached(value):
    return json.loads(canonical(value))


def unknown(reason: str) -> dict:
    return {"state": "unknown", "reason": reason}


@dataclass(frozen=True)
class ImageContext:
    binary_sha256: str
    architecture: str
    bits: int | None
    byte_order: str | None = None


@dataclass(frozen=True)
class Evidence:
    source: str
    selector: str


@dataclass
class Claim:
    value: object
    confidence: str
    basis: list[str]
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class Version:
    revision: str
    claims: list[Claim] = field(default_factory=list)
    change: str = "added"


@dataclass
class Fact:
    id: str
    subject: str
    predicate: str
    channel: str
    history: list[Version] = field(default_factory=list)


@dataclass(frozen=True)
class Entity:
    id: str
    kind: str
    scope: str
    anchor: object


class ObservationModel:
    """IDs anchor objects; properties are claims, never silently selected winners.

    Confidence is qualitative, NOT a calibrated probability or semantic proof.
    A missing observation in a later revision does not retract an earlier claim.
    Queries for a revision never carry that older claim forward implicitly.
    """

    def __init__(self, context: ImageContext, *, max_entities: int = 150000):
        self.context = context
        self.max_entities = max_entities
        self.entities: dict[str, Entity] = {}
        self.sources: dict[str, dict] = {}
        self.facts: dict[str, Fact] = {}
        self._by_subject: dict[str, set[str]] = {}
        self.issues: dict[str, dict] = {}
        self.revisions: list[str] = []

    def entity(self, kind: str, scope: str, anchor) -> str:
        if kind not in KINDS:
            raise ValueError(f"Unknown entity kind: {kind}")
        anchor = detached(anchor)
        key = kind + ":" + content_id([SCHEMA, asdict(self.context), kind, scope, anchor])
        if key not in self.entities:
            if len(self.entities) >= self.max_entities:
                raise ValueError("Observation entity budget exceeded")
            self.entities[key] = Entity(key, kind, scope, anchor)
        return key

    def source(self, channel: str, raw_sha256: str, *, locator: str, command: str, producer: str) -> str:
        value = {"channel": channel, "raw_sha256": raw_sha256, "locator": locator,
                 "command": command, "producer": producer}
        key = "source:" + content_id(value)
        self.sources[key] = {"id": key, **value}
        return key

    def observe(self, subject: str, predicate: str, value, evidence: Evidence, *,
                confidence: str = "reported", basis: tuple[str, ...] = (), revision: str = "r0") -> str:
        if subject not in self.entities or evidence.source not in self.sources:
            raise ValueError("Unregistered subject/evidence")
        if confidence not in CONFIDENCE or not basis:
            raise ValueError("Every claim requires qualitative confidence and a basis")
        if revision in self.revisions and revision != self.revisions[-1]:
            raise ValueError("Past fact revisions are immutable")
        value = detached(value)
        channel = self.sources[evidence.source]["channel"]
        key = "fact:" + content_id([subject, predicate, channel])
        fact = self.facts.setdefault(key, Fact(key, subject, predicate, channel))
        self._by_subject.setdefault(subject, set()).add(key)
        if revision not in self.revisions:
            self.revisions.append(revision)
        version = next((v for v in fact.history if v.revision == revision), None)
        if version is None:
            if fact.history and revision != self.revisions[-1]:
                raise ValueError("Cannot append a past revision to fact history")
            version = Version(revision)
            fact.history.append(version)
        signature = canonical([value, confidence, sorted(basis)])
        claim = next((c for c in version.claims
                      if canonical([c.value, c.confidence, c.basis]) == signature), None)
        if claim is None:
            claim = Claim(value, confidence, sorted(basis))
            version.claims.append(claim)
            version.claims.sort(key=lambda c: canonical([c.value, c.confidence, c.basis]))
        if evidence not in claim.evidence:
            claim.evidence.append(evidence)
            claim.evidence.sort(key=lambda e: (e.source, e.selector))
        index = fact.history.index(version)
        if index:
            before = [canonical([c.value, c.confidence, c.basis]) for c in fact.history[index - 1].claims]
            after = [canonical([c.value, c.confidence, c.basis]) for c in version.claims]
            version.change = "unchanged" if before == after else "changed"
        return key

    def claims(self, subject: str, predicate: str, revision: str = "r0") -> list[tuple[str, Claim]]:
        return [(fact.id, claim) for key in sorted(self._by_subject.get(subject, ()))
                if (fact := self.facts[key]).predicate == predicate
                for version in fact.history if version.revision == revision for claim in version.claims]

    def issue(self, code: str, subjects: list[str], *, revision: str, message: str,
              facts: list[str], kind: str = "contradiction", severity: str = "warning") -> str:
        value = {"code": code, "subjects": sorted(subjects), "revision": revision,
                 "kind": kind, "severity": severity, "message": message, "facts": sorted(set(facts))}
        key = "issue:" + content_id(value)
        self.issues[key] = {"id": key, **value}
        return key

    def detect_claim_conflicts(self, revision: str = "r0"):
        """Only same-channel scalar inconsistencies. Cross-IR differences need rules."""
        for fact in self.facts.values():
            if fact.predicate not in {
                "entry", "bits", "size", "bytes", "range", "storage", "type", "instruction_count",
                "reported_size_bytes", "description", "operation", "representation",
            }:
                continue
            claims = [c for v in fact.history if v.revision == revision for c in v.claims
                      if not (isinstance(c.value, dict) and c.value.get("state") == "unknown")]
            if len({canonical(c.value) for c in claims}) > 1:
                self.issue("inconsistent-source-claims", [fact.subject], revision=revision,
                           message=f"Different {fact.predicate} claims in {fact.channel}",
                           facts=[fact.id], severity="error")

    def to_dict(self) -> dict:
        return {"schema": SCHEMA, "context": asdict(self.context), "revisions": list(self.revisions),
                "entities": [asdict(self.entities[k]) for k in sorted(self.entities)],
                "sources": [self.sources[k] for k in sorted(self.sources)],
                "facts": [asdict(self.facts[k]) for k in sorted(self.facts)],
                "issues": [self.issues[k] for k in sorted(self.issues)]}

    @classmethod
    def from_dict(cls, data: dict) -> ObservationModel:
        if data["schema"] != SCHEMA:
            raise ValueError("Unsupported observation schema")
        model = cls(ImageContext(**data["context"]))
        model.revisions = list(data["revisions"])
        model.entities = {e["id"]: Entity(**e) for e in data["entities"]}
        model.sources = {e["id"]: detached(e) for e in data["sources"]}
        for item in data["facts"]:
            value = {k: v for k, v in item.items() if k != "history"}
            fact = Fact(**value)
            for version in item["history"]:
                claims = [Claim(c["value"], c["confidence"], c["basis"],
                                [Evidence(**e) for e in c["evidence"]]) for c in version["claims"]]
                fact.history.append(Version(version["revision"], claims, version["change"]))
            model.facts[fact.id] = fact
            model._by_subject.setdefault(fact.subject, set()).add(fact.id)
        model.issues = {e["id"]: detached(e) for e in data["issues"]}
        model.validate()
        return model

    def validate(self):
        if len(self.entities) > self.max_entities or len(set(self.revisions)) != len(self.revisions):
            raise ValueError("Invalid model budget/revisions")
        for entity in self.entities.values():
            expected = entity.kind + ":" + content_id(
                [SCHEMA, asdict(self.context), entity.kind, entity.scope, entity.anchor])
            if entity.kind not in KINDS or expected != entity.id:
                raise ValueError("Invalid entity identity")
        for key, source in self.sources.items():
            if key != "source:" + content_id({k: v for k, v in source.items() if k != "id"}):
                raise ValueError("Invalid source identity")
        for fact in self.facts.values():
            if fact.subject not in self.entities or fact.id != "fact:" + content_id(
                    [fact.subject, fact.predicate, fact.channel]):
                raise ValueError("Invalid fact identity")
            for version in fact.history:
                if version.revision not in self.revisions:
                    raise ValueError("Missing fact revision")
                for claim in version.claims:
                    if not claim.basis or not claim.evidence or claim.confidence not in CONFIDENCE:
                        raise ValueError("Missing fact provenance/confidence")
                    for evidence in claim.evidence:
                        if (evidence.source not in self.sources
                                or self.sources[evidence.source]["channel"] != fact.channel):
                            raise ValueError("Invalid fact evidence")
                    canonical(claim.value)
        for issue in self.issues.values():
            if (not all(s in self.entities for s in issue["subjects"])
                    or not all(f in self.facts for f in issue["facts"])):
                raise ValueError("Invalid issue evidence")

    def semantic_dict(self, revision: str = "r0") -> dict:
        """Stable projection excludes raw dump hashes, paths and observation history."""
        facts = []
        subjects = set()
        for fact in sorted(self.facts.values(), key=lambda f: f.id):
            versions = [v for v in fact.history if v.revision == revision]
            if not versions:
                continue
            subjects.add(fact.subject)
            facts.append({"id": fact.id, "subject": fact.subject, "predicate": fact.predicate,
                          "channel": fact.channel,
                          "claims": [{"value": c.value, "confidence": c.confidence, "basis": c.basis}
                                     for c in versions[0].claims]})
        issues = [{k: v for k, v in item.items() if k not in ("id", "revision")}
                  for item in self.issues.values() if item["revision"] == revision]
        return {"schema": SCHEMA, "context": asdict(self.context),
                "entities": [asdict(self.entities[k]) for k in sorted(subjects)],
                "facts": facts, "issues": sorted(issues, key=canonical)}

    def semantic_digest(self, revision: str = "r0") -> str:
        return content_id(self.semantic_dict(revision))
