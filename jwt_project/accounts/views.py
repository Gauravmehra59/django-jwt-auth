import json
import jwt
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth import authenticate
from django.conf import settings
from .jwt_utils import (
    generate_access_token,
    generate_refresh_token
)


@csrf_exempt
def login_view(request):
    if request.method != "POST":
        return JsonResponse(
            {
                "message": "POST required"
            },
            status=405
        )

    body = json.loads(request.body)
    username = body.get("username")
    password = body.get("password")

    user = authenticate(username=username, password=password)

    if not user:
        return JsonResponse(
            {
                "message": "Invalid Credentials"
            },
            status=401
        )

    return JsonResponse(
        {
            "access_token": generate_access_token(user.id),
            "refresh_token": generate_refresh_token(user.id)
        }
    )


def dashboard(request):
    if not hasattr(request, "user_id"):
        return JsonResponse(
            {
                "message": "Unauthorized"
            },
            status=401
        )

    return JsonResponse(
        {
            "message": "Welcome to dashboard",
            "user_id": request.user_id
        },
        status=200
    )


@csrf_exempt
def refresh_token_view(request):
    if request.method != "POST":
        return JsonResponse(
            {
                "message": "POST required"
            },
            status=405
        )

    body = json.loads(
        request.body
    )

    refresh_token = body.get("refresh_token")
    try:
        payload = jwt.decode(
            refresh_token,
            settings.SECRET_KEY,
            algorithms=["HS256"]
        )

        if payload.get("type") != "refresh":
            return JsonResponse({
                "message": "Invalid refresh token"
            }, status=401
            )

        new_access = generate_access_token(payload.get("user_id"))
        return JsonResponse(
            {
                "access_token": new_access
            },
            status=200
        )

    except jwt.ExpiredSignatureError:
        return JsonResponse(
            {
                "message": "Refresh Token expired"
            },
            status=401
        )
    except jwt.InvalidTokenError:
        return JsonResponse(
            {
                "message": "Invalid token"
            },
            status=401
        )
