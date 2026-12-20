from django.urls import path

from . import views

urlpatterns = [
    path("advisories", views.advisory_list, name="advisories"),
    path("advisories/<uuid:advisory_id>", views.advisory_detail, name="advisory"),
]
