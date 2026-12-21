"""Reading CSAF 2.0 documents: the parts every vendor shares. Vendor rules stay in their modules."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime


class CsafError(Exception):
    """The document cannot be read as a CSAF advisory. The message is the reason."""


def load(document):
    """A parsed JSON object from bytes, text or a dict; CsafError otherwise."""
    if isinstance(document, dict):
        data = document
    elif isinstance(document, bytes | str):
        try:
            data = json.loads(document)
        except (ValueError, UnicodeDecodeError, RecursionError) as error:
            raise CsafError(f"not JSON: {error}") from None
    else:
        raise CsafError("not a document")
    if not isinstance(data, dict):
        raise CsafError("not a JSON object")
    if not isinstance(data.get("document"), dict):
        raise CsafError("no document section")
    return data


def tracking_id(data):
    value = (data["document"].get("tracking") or {}).get("id")
    if not isinstance(value, str) or not value.strip():
        raise CsafError("no tracking ID")
    return value.strip()


def timestamp(value):
    """A CSAF date; one without a time zone is read as UTC. None if absent or unreadable."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def dates(data):
    tracking = data["document"].get("tracking") or {}
    return timestamp(tracking.get("initial_release_date")), timestamp(
        tracking.get("current_release_date")
    )


def self_url(data):
    for reference in data["document"].get("references") or ():
        if isinstance(reference, dict) and reference.get("category") == "self":
            return str(reference.get("url") or "")
    return ""


def withdrawn(data):
    return data["document"].get("category") == "csaf_withdrawn"


def notes(entries, skip=("legal_disclaimer",)):
    texts = []
    for note in entries or ():
        if isinstance(note, dict) and note.get("category") not in skip:
            text = str(note.get("text") or "").strip()
            if text and text not in texts:
                texts.append(text)
    return texts


@dataclass(frozen=True)
class Leaf:
    """One product of the product tree with the branch names above it."""

    product_id: str
    name: str
    product_name: str  # the nearest "product_name" branch
    category: str  # the leaf branch's category
    leaf_name: str  # the leaf branch's name
    model_numbers: tuple = ()


def leaves(data):
    """Every product in the product tree by ID. CsafError when there is no product tree."""
    return {leaf.product_id: leaf for leaf in all_leaves(data)}


def all_leaves(data):
    """Every product in the product tree, in order; one ID may appear more than once."""
    tree = data.get("product_tree")
    if not isinstance(tree, dict):
        raise CsafError("no product tree")
    found = []

    def walk(branches, product_name):
        for branch in branches or ():
            if not isinstance(branch, dict):
                continue
            name = str(branch.get("name") or "")
            here = name if branch.get("category") == "product_name" else product_name
            product = branch.get("product")
            if isinstance(product, dict) and product.get("product_id"):
                helper = product.get("product_identification_helper") or {}
                found.append(
                    Leaf(
                        product_id=str(product["product_id"]),
                        name=str(product.get("name") or ""),
                        product_name=here,
                        category=str(branch.get("category") or ""),
                        leaf_name=name,
                        model_numbers=tuple(str(m) for m in helper.get("model_numbers") or ()),
                    )
                )
            walk(branch.get("branches"), here)

    walk(tree.get("branches"), "")
    for product in tree.get("full_product_names") or ():
        if isinstance(product, dict) and product.get("product_id"):
            found.append(
                Leaf(str(product["product_id"]), str(product.get("name") or ""), "", "", "")
            )
    if not found:
        raise CsafError("no products in the product tree")
    return found


def vulnerabilities(data):
    return [v for v in data.get("vulnerabilities") or () if isinstance(v, dict)]


def base_scores(score):
    """Every CVSS base score in one ``scores`` entry, with its severity."""
    found = []
    for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
        value = score.get(key)
        if isinstance(value, dict) and isinstance(value.get("baseScore"), int | float):
            found.append((float(value["baseScore"]), str(value.get("baseSeverity") or "")))
    return found


def severity_of(score):
    """The CVSS qualitative rating of a base score."""
    if score is None:
        return ""
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW" if score > 0 else "NONE"


def vendor_names(document):
    """The names of the top "vendor" branches of a CSAF product tree, if it is one."""
    if not isinstance(document, dict):
        return set()
    tree = document.get("product_tree")
    if not isinstance(tree, dict):
        return set()
    return {
        str(branch.get("name") or "")
        for branch in tree.get("branches") or ()
        if isinstance(branch, dict) and branch.get("category") == "vendor"
    }


def as_json(body):
    """A fetched body as a parsed object, or the bytes when it is not JSON (the parser then
    rejects it with a reason)."""
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return body
