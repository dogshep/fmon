"""RSS 2.0 parsing for vendor feeds. Feeds come from outside, so XML is read with defusedxml:
entity declarations and external entities are refused."""

from dataclasses import dataclass, field

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring


class RssError(Exception):
    pass


@dataclass(frozen=True)
class Item:
    title: str
    link: str
    guid: str
    published: str
    # Other child elements by their full name, such as "{namespace}link".
    extra: dict = field(default_factory=dict)


def parse(data):
    try:
        root = fromstring(data)
    except (DefusedXmlException, ParseError, ValueError) as error:
        raise RssError(f"not a readable feed: {type(error).__name__}") from None
    channel = root.find("channel")
    if root.tag != "rss" or channel is None:
        raise RssError("not an RSS 2.0 feed")
    items = []
    for node in channel.findall("item"):
        plain, extra = {}, {}
        for child in node:
            text = (child.text or "").strip()
            if child.tag.startswith("{"):
                extra[child.tag] = text
            else:
                plain[child.tag] = text
        items.append(
            Item(
                title=plain.get("title", ""),
                link=plain.get("link", ""),
                guid=plain.get("guid", ""),
                published=plain.get("pubDate", ""),
                extra=extra,
            )
        )
    return items
