from django.urls import path

from . import views

urlpatterns = [
    path("login", views.login, name="login"),
    path("logout", views.logout_view, name="logout"),
    path("mfa/setup", views.mfa_setup, name="mfa_setup"),
    path("mfa/verify", views.mfa_verify, name="mfa_verify"),
    path("account", views.account, name="account"),
    path("users", views.user_list, name="users"),
    path("users/new", views.user_new, name="user_new"),
    path("users/<uuid:user_id>", views.user_detail, name="user"),
]
