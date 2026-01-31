from django.urls import path
from .views import (
    login_view,
    dashboard,
    refresh_token_view
)

urlpatterns = [
    path(
        "login/",
        login_view
    ),
    path(
        "dashboard/",
        dashboard
    ),
    path(
        "refresh_token/",
        refresh_token_view
    )
]
