from django.urls import include, path

from vault.views import index

urlpatterns = [path("", index), path("api/", include("vault.urls"))]
