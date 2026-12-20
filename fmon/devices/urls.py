from django.urls import path

from . import views

CLIENT = "clients/<uuid:client_id>/devices"
ONE = "devices/<uuid:device_id>"

urlpatterns = [
    path(CLIENT, views.device_list, name="devices"),
    path(CLIENT + "/new", views.device_new, name="device_new"),
    path(CLIENT + "/import", views.device_import, name="device_import"),
    path(CLIENT + "/import/<uuid:batch_id>", views.device_import_batch, name="device_import_batch"),
    path("devices/template.csv", views.device_template, name="device_template"),
    path("devices/template.xlsx", views.device_template_xlsx, name="device_template_xlsx"),
    path(ONE, views.device_detail, name="device"),
    path(ONE + "/export.csv", views.device_export, name="device_export"),
    path(ONE + "/edit", views.device_edit, name="device_edit"),
    path(ONE + "/archive", views.device_archive, name="device_archive"),
    path(ONE + "/restore", views.device_restore, name="device_restore"),
]
