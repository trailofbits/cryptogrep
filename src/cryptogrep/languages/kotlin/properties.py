"""
Java getters as Kotlin shows them: a Java method `getX()` (or `isX()`) is a
property of Kotlin code, named by the Kotlin compiler's rule
(`propertyNameByGetMethodName`): `getIV` is `iv`, `getBlockSize` is
`blockSize`, `getURLConnection` is `urlConnection`.
"""

from __future__ import annotations

LOWER = "abcdefghijklmnopqrstuvwxyz0123456789"


def property_name(method: str) -> str | None:
    """The Kotlin property name of a Java getter, or None if it is not one."""
    if method.startswith("is") and len(method) > 2 and method[2].isupper():
        # `isStrongBoxBacked` keeps its name.
        return method
    if not (method.startswith("get") and len(method) > 3 and method[3].isupper()):
        return None
    rest = method[3:]
    if len(rest) == 1 or not rest[1].isupper():
        return rest[0].lower() + rest[1:]
    end = next((i for i, c in enumerate(rest) if not c.isupper()), None)
    if end is None:
        return rest.lower()
    return rest[: end - 1].lower() + rest[end - 1 :]


def getter_names(name: str) -> list[str]:
    """The Java getters that Kotlin shows as the property `name`, exactly."""
    if name.startswith("is") and len(name) > 2 and name[2].isupper():
        return [name]
    lead = len(name) - len(name.lstrip(LOWER))
    candidates = {
        "get" + name[:k].upper() + name[k:] for k in range(1, max(lead, 1) + 1)
    }
    return sorted(c for c in candidates if property_name(c) == name)


def setter_name(getter: str) -> str:
    """The Java setter that goes with a getter: `setKeySize` for `getKeySize`."""
    if getter.startswith("is"):
        return "set" + getter[2:]
    return "set" + getter[3:]
