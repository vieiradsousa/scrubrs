from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from scrubrs._scrubber import Scrubber, _default


def scrub_json(
    value: Any,
    scrubber: Scrubber | None = None,
    *,
    keys: bool = False,
    default: Callable[[Any], Any] | None = None,
) -> Any:
    """Return a scrubbed copy of nested dicts, lists, tuples and strings.

    Each string is scrubbed as if it stood alone. Its key only counts as the word
    that an SSN needs nearby, as in `{"ssn": "123-45-6789"}`. An integer whose
    digits match a detector becomes a string. `None`, booleans and floats are
    returned as they are, without being checked.

    Dictionary keys are left alone unless `keys` is true. Keys that become equal
    by scrubbing get `~2`, `~3` and so on appended, so no entry is lost.

    For any other type, `default` is called, as in `json.dumps`, and its result
    is scrubbed. Without `default` such a value raises `TypeError`, because
    passing it on would mean passing it on unchecked. As in `json.dumps`, an
    integer with more digits than `sys.get_int_max_str_digits()` raises
    `ValueError`.
    """
    chosen = scrubber or _default
    parents: set[int] = set()

    def other(item: Any) -> Any:
        if default is None:
            raise TypeError(
                f"cannot scrub an object of type {type(item).__name__}; "
                "pass `default` to convert it"
            )
        return walk(default(item), chosen, keys, other, parents)

    return walk(value, chosen, keys, other, parents)


def walk(
    value: Any,
    scrubber: Scrubber,
    keys: bool,
    other: Callable[[Any], Any],
    parents: set[int],
    name: str = "",
) -> Any:
    """Scrub `value`, which stands under the key `name`.

    `other` returns the final form of any unsupported object.
    """
    if isinstance(value, str):
        return scrubber._core.scrub_named(name, value)
    if value is None or isinstance(value, (bool, float)):
        return value
    if isinstance(value, int):
        text = str(value)
        return scrubber.scrub(text) if scrubber.find(text) else value

    if id(value) in parents:
        raise ValueError("circular reference")
    parents.add(id(value))
    try:
        if isinstance(value, Mapping):
            out: dict[Any, Any] = {}
            seen: dict[Any, int] = {}
            for k, v in value.items():
                key = base = walk(k, scrubber, keys, other, parents) if keys else k
                n = seen.get(base, 1)
                while key in out:
                    n += 1
                    key = f"{base}~{n}"
                seen[base] = n
                inner = k if isinstance(k, str) else ""
                out[key] = walk(v, scrubber, keys, other, parents, inner)
            return out
        if isinstance(value, (list, tuple)):
            items = [walk(v, scrubber, keys, other, parents, name) for v in value]
            return items if isinstance(value, list) else tuple(items)
        return other(value)
    finally:
        parents.discard(id(value))
