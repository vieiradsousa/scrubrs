from typing import final

KINDS: list[str]

def max_len(kind: str) -> int | None: ...
def before_fork() -> None: ...
def after_fork(child: bool) -> None: ...

@final
class Vault:
    """In-memory table of tokens and the originals they stand for.

    Whoever holds the vault can undo the redaction. The originals stay in
    process memory until `clear()` or garbage collection; the memory is not
    wiped. A vault cannot be pickled, and its repr shows only its size.
    """

    def __new__(cls) -> Vault: ...
    def restore(self, text: str) -> str:
        """Replace this vault's tokens in `text` by their originals, in one pass."""

    def clear(self) -> None:
        """Forget everything. Tokens issued earlier can no longer be restored."""

    def __len__(self) -> int: ...
    def __bool__(self) -> bool: ...

@final
class ScrubberCore:
    def __new__(
        cls,
        kinds: list[str],
        custom: list[tuple[str, str, int]],
        rfc_check_digit: bool,
        ssn_requires_context: bool,
        *,
        mask: tuple[int, str] | None = None,
        key: bytes | None = None,
        vault: Vault | None = None,
    ) -> ScrubberCore: ...
    def scrub(self, text: str) -> str: ...
    def scrub_named(self, name: str, text: str) -> str: ...
    def find(self, text: str) -> list[tuple[str, int, int]]: ...
    @property
    def max_match_bytes(self) -> int: ...
    def stream(self) -> StreamCore: ...

@final
class StreamCore:
    def feed(self, chunk: str, fin: bool) -> str: ...
    @property
    def pending_bytes(self) -> int: ...
