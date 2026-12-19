from django.db import connection, transaction
from django.http import HttpResponse
from django.shortcuts import redirect
from django.views.decorators.http import require_safe

from fmon.access import ANYONE, SIGNED_IN, access
from fmon.crypto.check import verify_key


@access(ANYONE)
@require_safe
def healthz(request):
    """Database and key check. Says only whether they work."""
    try:
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
            verify_key()
    except Exception:
        return HttpResponse("unavailable", status=503, content_type="text/plain")
    return HttpResponse("ok", content_type="text/plain")


@access(SIGNED_IN)
@require_safe
def home(request):
    return redirect("account")
