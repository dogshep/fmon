"""Hide values whose names suggest a secret before they are written."""

MASK = "***"
SENSITIVE = (
    "password",
    "secret",
    "token",
    "code",
    "recovery",
    "key",
    "cookie",
    "authorization",
    "csrf",
)


def mask(value):
    if isinstance(value, dict):
        return {
            name: MASK if any(word in str(name).lower() for word in SENSITIVE) else mask(inner)
            for name, inner in value.items()
        }
    if isinstance(value, list | tuple):
        return [mask(inner) for inner in value]
    return value
