"""A fake transport: answers from a table of URLs, records what was asked. No network."""

import io

from fmon.feeds.http import Raw


class Fake:
    def __init__(self, answers=None):
        # url -> bytes, (status, headers, bytes), or an exception to raise
        self.answers = dict(answers or {})
        self.requests = []
        # (test of the address, answer) for addresses not in the table
        self.rules = []

    def when(self, test, answer):
        self.rules.append((test, answer))
        return self

    def __call__(self, request, timeout):
        self.requests.append(request)
        answer = self.answers.get(request.full_url)
        if answer is None:
            answer = next((a for test, a in self.rules if test(request.full_url)), None)
        if callable(answer) and not isinstance(answer, BaseException):
            answer = answer(request.full_url)
        if answer is None:
            return Raw(404, {}, io.BytesIO(b"not found"))
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, bytes):
            return Raw(200, {"etag": '"e1"'}, io.BytesIO(answer))
        status, headers, body = answer
        return Raw(status, {k.lower(): v for k, v in headers.items()}, io.BytesIO(body))

    def header(self, index, name):
        return dict(self.requests[index].header_items()).get(name.capitalize()) or dict(
            self.requests[index].header_items()
        ).get(name)
