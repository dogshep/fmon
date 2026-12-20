import pytest

from fmon.vendors import get
from fmon.vendors.base import Unparsed

paloalto = get("paloalto")


def v(text):
    return paloalto.parse_version("PAN-OS", text)


def test_order_with_hotfixes():
    texts = ["11.1.6", "11.1.6-h1", "11.1.6-h3", "11.1.7", "11.2.0"]
    versions = [v(t) for t in texts]
    assert versions == sorted(versions)
    assert len(set(versions)) == len(versions)


def test_accepted():
    assert not isinstance(v("10.2.10-h14"), Unparsed)
    assert v("10.2.10-h14") > v("10.2.10-h9")


def test_branch_and_fix_line():
    assert paloalto.branch(v("11.1.6-h3")) == "11.1"
    assert paloalto.fix_line(v("11.1.6-h3")) == "11.1.6"
    assert paloalto.branch_order("10.2", "11.1") < 0
    assert paloalto.unlisted_newer == "not_affected"


@pytest.mark.parametrize("text", ["", "11.1", "11.1.6-h", "11.1.6-hx", "11.1.6-c12", None])
def test_rejected_with_reason(text):
    result = v(text)
    assert isinstance(result, Unparsed)
    assert result.reason
