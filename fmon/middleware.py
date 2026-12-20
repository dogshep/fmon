"""One transaction per request, its scope, and its audit entries.

AuditMiddleware sits above everything that can answer a request. A change and its
entry are committed together; a refused or failed request is rolled back and its
entry written separately. If an entry cannot be written, the answer is 503.
"""

import logging
import traceback

from django.conf import settings
from django.db import transaction
from django.http import HttpResponse
from django.template.loader import render_to_string

from fmon import context, scope
from fmon.audit.record import ANONYMOUS, Actor, record

logger = logging.getLogger("fmon")

REFUSALS = (403, 429)


class AuditMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        token = context.begin(request)
        try:
            return self._handle(request)
        except Exception as error:
            # The type only: exception text can carry data.
            logger.error("request not recorded: %s", type(error).__name__)
            return HttpResponse(render_to_string("503.html"), status=503)
        finally:
            context.end(token)

    def process_exception(self, request, exception):
        # Django's own error log is off: it prints exception text, which can carry data.
        frames = "".join(traceback.format_tb(exception.__traceback__))
        logger.error("unhandled %s\n%s", type(exception).__name__, frames)

    def _handle(self, request):
        with transaction.atomic():
            response = self.get_response(request)
            failed = response.status_code in (403, 404) or response.status_code >= 500
            # fmon_keep protects sign-in failure and lockout counters.
            rolled_back = failed and not getattr(response, "fmon_keep", False)
            if rolled_back:
                transaction.set_rollback(True)
            else:
                self._write(request, response)
        if rolled_back:
            with transaction.atomic():
                self._write(request, response)
        return response

    def _write(self, request, response):
        status = response.status_code
        proxied = "HTTP_X_FORWARDED_FOR" in request.META
        if request.path == "/healthz" and status == 200 and not proxied:
            return
        current = context.current()
        actor = getattr(request, "fmon_actor", ANONYMOUS)
        refused = current.refused or status == 403
        match = request.resolver_match
        if match:
            route = match.route
        elif request.path.startswith(settings.STATIC_URL):
            # Stylesheets and scripts that load fine are not worth an entry each page;
            # a missing or refused one still is.
            if status < 400:
                return
            route = "static"
        else:
            route = "unmatched"
        if refused or status in REFUSALS:
            outcome = "refused"
        else:
            outcome = "failed" if status >= 400 else "success"
        method = request.method[:10]
        entry = {"actor": actor, "client": current.client, "target": ("route", "", route)}
        record("request", outcome, details={"method": method, "status": status}, **entry)
        if refused:
            record("access.denied", "refused", details={"method": method}, **entry)


class ScopeMiddleware:
    """Below AuthenticationMiddleware: a signed-in user sees their own clients."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = request.user
        if not user.is_authenticated:
            return self.get_response(request)
        request.fmon_actor = Actor("user", user.pk, user.email)
        with scope.for_user(user):
            return self.get_response(request)
