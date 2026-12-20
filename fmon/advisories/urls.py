from django.urls import path

from . import views

urlpatterns = [
    path("advisories", views.advisory_list, name="advisories"),
    path("advisories/<uuid:advisory_id>", views.advisory_detail, name="advisory"),
    path("advisories/<uuid:advisory_id>/export.csv", views.advisory_export, name="advisory_export"),
]
