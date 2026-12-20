"""The lowest version on a device's branch for which every advisory gives "not affected".

Found without vendor knowledge (research section 10): try every fixed version the device's
advisories name on its branch, above its version, in order, re-evaluating each advisory.
"""

from types import SimpleNamespace

from fmon.vendors.base import Unparsed

from .rules import decide


def _clear(device, version_text, advisories, vendor):
    candidate = SimpleNamespace(product=device.product, model=device.model, version=version_text)
    return all(decide(candidate, standard, vendor) is None for standard in advisories)


def fix_all(device, advisories, vendor):
    """The version text to upgrade to, the current version if nothing is open, or None."""
    current = vendor.parse_version(device.product, device.version)
    if isinstance(current, Unparsed):
        return None
    advisories = list(advisories)
    if _clear(device, device.version, advisories, vendor):
        return device.version
    branch = vendor.branch(current)
    candidates = {}
    for standard in advisories:
        for status in standard.products:
            for text in status.fixed:
                value = vendor.parse_version(device.product, text)
                if not isinstance(value, Unparsed) and value > current:
                    if vendor.branch(value) == branch:
                        candidates.setdefault(value, text)
    for value in sorted(candidates):
        if _clear(device, candidates[value], advisories, vendor):
            return candidates[value]
    return None
