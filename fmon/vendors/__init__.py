"""The vendor registry. The core finds vendor modules only through ``get`` and ``all``."""

from importlib import import_module

# Adding a vendor is one line here and a package beside this file.
MODULES = ("fmon.vendors.fortinet", "fmon.vendors.paloalto")

_registry = None


def _load():
    global _registry
    if _registry is None:
        _registry = {}
        for name in MODULES:
            vendor = import_module(name).VENDOR
            _registry[vendor.key] = vendor
    return _registry


def get(key):
    """The vendor module registered under ``key``; KeyError if there is none."""
    return _load()[key]


def all():
    return tuple(_load().values())


def keys():
    """The registered vendors' keys, which are also their advisory source keys."""
    return tuple(_load())


def register(vendor):
    """For tests: add a vendor module (such as a fake one) to the registry."""
    _load()[vendor.key] = vendor


def unregister(key):
    _load().pop(key, None)
