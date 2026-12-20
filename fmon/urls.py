from django.urls import include, path

from fmon import views

urlpatterns = [
    path("", views.home, name="home"),
    path("healthz", views.healthz, name="healthz"),
    path("", include("fmon.accounts.urls")),
    path("", include("fmon.clients.urls")),
    path("", include("fmon.credentials.urls")),
    path("", include("fmon.audit.urls")),
    path("", include("fmon.advisories.urls")),
    path("", include("fmon.devices.urls")),
    path("", include("fmon.matching.urls")),
    path("", include("fmon.feeds.urls")),
]
