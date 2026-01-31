import jwt
from django.http import JsonResponse
from django.conf import settings


IGNORE_JWT_AUTHENTICATION_FOR_PATH = [
    "/api/refresh_token/",
    "/api/login/",
]


class JWTAuthenticationMiddlware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request, *args, **kwds):
        if request.path in IGNORE_JWT_AUTHENTICATION_FOR_PATH:
            return self.get_response(request)
        auth_header = request.headers.get("Authorization")

        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]

            try:
                payload = jwt.decode(
                    token,
                    settings.SECRET_KEY,
                    algorithms=["HS256"]
                )

                if payload.get("type") != "access":
                    return JsonResponse(
                        {
                            "message": "Invalid token type"
                        },
                        status=401
                    )

                request.user_id = payload.get("user_id")
            except jwt.ExpiredSignatureError:
                return JsonResponse(
                    {
                        "message": "Token expired"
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

        return self.get_response(request)
