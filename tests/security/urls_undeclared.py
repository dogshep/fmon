from django.http import HttpResponse
from django.urls import path

from fmon.urls import urlpatterns as real_patterns


def undeclared(request):
    return HttpResponse("should never be seen")


urlpatterns = [path("undeclared", undeclared), *real_patterns]
