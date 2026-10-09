from django.urls import path

from . import views as v

urlpatterns = [
    path("health", v.health),
    path("kdf", v.kdf_defaults),
    path("prelogin", v.prelogin),
    path("register", v.register),
    path("login", v.login_view),
    path("logout", v.logout_view),
    path("change-password", v.change_password),
    path("delete-account", v.delete_account),
    path("me", v.me),
    path("users/<str:username>/keys", v.public_keys),
    path("items", v.items),
    path("items/<int:pk>", v.item_detail),
    path("shares", v.shares),
    path("shares/<int:pk>", v.share_detail),
    path("audit", v.audit),
]
