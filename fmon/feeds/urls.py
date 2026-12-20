from django.urls import path

from . import views

urlpatterns = [
    path("feeds", views.feeds, name="feeds"),
    path("feeds/settings", views.feeds_settings, name="feeds_settings"),
    path("feeds/refresh", views.feeds_refresh, name="feeds_refresh"),
    path("feeds/import", views.feeds_import, name="feeds_import"),
]
