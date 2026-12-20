"""RSS from outside is parsed safely (research section 8)."""

from pathlib import Path

import pytest

from fmon.feeds.rss import RssError, parse

FEEDS = Path(__file__).parent.parent / "fixtures" / "feeds"
CSAF = "{https://fortiguard.fortinet.com/rss/ns/csaf}link"


def read(name):
    return (FEEDS / name).read_bytes()


def test_items_and_namespaced_links():
    items = parse(read("fortinet-ir.xml"))
    assert [i.link for i in items][0] == "https://fortiguard.fortinet.com/psirt/FG-IR-99-101"
    assert items[0].extra[CSAF].startswith("https://filestore.fortinet.com/fortiguard/psirt/")


@pytest.mark.parametrize("name", ["entity-expansion.xml", "external-entity.xml"])
def test_entities_are_refused(name):
    with pytest.raises(RssError):
        parse(read(name))


@pytest.mark.parametrize("data", [b"", b"not xml", b"<html><body/></html>"])
def test_other_files_are_refused(data):
    with pytest.raises(RssError):
        parse(data)
