"""Headers on every response: the Content Security Policy, no framing, no caching of pages."""

from django.conf import settings


class ContentSecurityPolicyMiddleware:
    """First in the list, so that error responses carry the policy too."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response["Content-Security-Policy"] = settings.CONTENT_SECURITY_POLICY
        response["X-Frame-Options"] = "DENY"
        # Pages name clients, people and credentials: a browser must not keep them.
        if not request.path.startswith(settings.STATIC_URL):
            response.setdefault("Cache-Control", "no-store")
        return response
