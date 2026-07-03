from django.urls import re_path
from . import consumers



websocket_urlpatterns = [
    # This route for individual chats is correct
    re_path(r'ws/chat/(?P<chat_type>\w+)/(?P<room_id>\w+)/$', consumers.ChatConsumer.as_asgi()),

    # Notification route is handled in notifications/routing.py
    
    # This route for calls is correct
    re_path(r'ws/call/$', consumers.CallConsumer.as_asgi()),
    
    # Route for presence updates (online/offline status)
    re_path(r'ws/presence/$', consumers.PresenceConsumer.as_asgi()),

    # Route for notifications
    re_path(r'ws/notifications/$', consumers.NotificationConsumer.as_asgi()),
]

