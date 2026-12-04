from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class ProgressSnapshot:
    candidates_tested: int
    duration_seconds: float
    candidates_per_second: float
    total_candidates: int | None
    status: str
    duplicates_skipped: int = 0
    remaining_candidates: int | None = None
    completion_percent: float | None = None
    eta_seconds: float | None = None
    current_candidates_per_second: float = 0.0
    bytes_counted: int = 0
    total_bytes: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class AttackResult:
    session_id: str
    created_at: str
    target_hash: str
    algorithm: str
    attack_type: str
    wordlist: str | None
    candidates_tested: int
    duration_seconds: float
    candidates_per_second: float
    status: str
    recovered_candidate: str | None
    total_candidates: int | None
    duplicates_skipped: int = 0
    remaining_candidates: int | None = None
    completion_percent: float | None = None
    eta_seconds: float | None = None
    wordlist_size_bytes: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)
