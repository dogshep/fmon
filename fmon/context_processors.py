"""What the navigation shows. Only links: every page still checks in its service."""

from fmon import scope


def navigation(request):
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {}
    current = scope.current()
    return {"nav_users": user.is_platform_admin or bool(current.admin_client_ids)}
