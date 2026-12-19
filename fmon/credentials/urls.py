from django.urls import path

from . import views

BASE = "clients/<uuid:client_id>/credentials"
ONE = BASE + "/<uuid:credential_id>"

urlpatterns = [
    path(BASE, views.credential_list, name="credentials"),
    path(BASE + "/new", views.credential_new, name="credential_new"),
    path(ONE + "/replace", views.credential_replace, name="credential_replace"),
    path(ONE + "/delete", views.credential_delete, name="credential_delete"),
]
