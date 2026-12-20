from django.urls import path

from . import views

urlpatterns = [
    path("fleet", views.fleet_summary, name="fleet"),
    path("fleet/export.csv", views.fleet_export, name="fleet_export"),
]
