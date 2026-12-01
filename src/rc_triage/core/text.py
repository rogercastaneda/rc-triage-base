from collections.abc import Sequence


def clean(value: str) -> str:
    """Values come from scanned repositories: drop control characters before reaching the terminal."""
    return "".join(character for character in value if character.isprintable())


def table(rows: Sequence[Sequence[str]]) -> list[str]:
    cleaned = [[clean(cell) for cell in row] for row in rows]
    widths = [max(map(len, column)) for column in zip(*cleaned)]
    return ["  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in cleaned]
