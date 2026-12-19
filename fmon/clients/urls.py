from django.urls import path

from . import views

urlpatterns = [
    path("clients", views.client_list, name="clients"),
    path("clients/new", views.client_new, name="client_new"),
    path("clients/<uuid:client_id>", views.client_detail, name="client"),
    path("clients/<uuid:client_id>/rename", views.client_rename, name="client_rename"),
    path("clients/<uuid:client_id>/archive", views.client_archive, name="client_archive"),
    path("clients/<uuid:client_id>/restore", views.client_restore, name="client_restore"),
    path("clients/<uuid:client_id>/remove", views.client_remove, name="client_remove"),
]
