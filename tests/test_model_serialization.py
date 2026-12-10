from dataclasses import dataclass
from pathlib import Path

from cryptogrep.model import LocalOrigin, Location, SourceFile, Symbol, UsageSite


@dataclass(frozen=True)
class OtherOrigin:
    def uri(self, path: Path, start_line: int, end_line: int) -> str:
        return f"other:{path}#{start_line}"


def site(file: SourceFile) -> UsageSite:
    return UsageSite(
        target=Symbol("New", frozenset({"crypto/sha512", "crypto/sha256"})),
        text="sha512.New",
        location=Location(file, 1, 2, 3, 4),
    )


def test_usage_site_round_trips() -> None:
    file = SourceFile(Path("/src/main.go"), LocalOrigin())
    assert UsageSite.from_dict(site(file).to_dict(), file) == site(file)


def test_serialized_usage_site_does_not_depend_on_the_file() -> None:
    file = SourceFile(Path("/src/main.go"), LocalOrigin())
    moved = SourceFile(Path("/elsewhere/main.go"), OtherOrigin())
    data = site(file).to_dict()
    assert data == site(moved).to_dict()
    assert UsageSite.from_dict(data, moved) == site(moved)
