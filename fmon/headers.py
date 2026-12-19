"""The Content Security Policy: pages load FMON's own static files and nothing else."""

from django.conf import settings


class ContentSecurityPolicyMiddleware:
    """First in the list, so that error responses carry the policy too."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response["Content-Security-Policy"] = settings.CONTENT_SECURITY_POLICY
        response["X-Frame-Options"] = "DENY"
        return response
