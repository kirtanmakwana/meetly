# routing.py
from django.urls import re_path
from . import consumers

# Replace if IP has changed - WebSocket routing for 192.168.150.138:8050
websocket_urlpatterns = [
    re_path(r'ws/users/$', consumers.UserCountConsumer.as_asgi()),]