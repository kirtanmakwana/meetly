from django.conf import settings
from django.utils.deprecation import MiddlewareMixin

class CSPMiddleware(MiddlewareMixin):
    def process_response(self, request, response):
        if not response.has_header('Content-Security-Policy'):
        # Construct your CSP string here
            csp_policy = (
            "default-src 'self';"
            "script-src 'self' 'unsafe-inline' 'unsafe-eval';"
            "style-src 'self' 'unsafe-inline';"
            "img-src 'self' data:;"
            f"connect-src 'self' wss://{request.get_host()};" # Dynamically get host
            "font-src 'self';"
            "object-src 'none';"
            "base-uri 'self';"
            "form-action 'self';"
            "frame-ancestors 'self';"
            "upgrade-insecure-requests;"
            )
        response['Content-Security-Policy'] = csp_policy
        return response