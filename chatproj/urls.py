from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from django.http import JsonResponse

def _stub_empty(request, *args, **kwargs):
    return JsonResponse({'results': [], 'count': 0, 'events': []})

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', include('chat.urls')),
    path('dashboard/', include('dashboard.urls')),

    # Stub lookout routes to prevent 404 spam from calender.js/dashboard.js
    path('lookout/api-calendar-events/', _stub_empty),
    path('lookout/api-calendar-events/<int:pk>/', _stub_empty),
    path('lookout/api-calendar-categories/', _stub_empty),
]

# # Serve media files in development
# if settings.DEBUG:
#     urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)

if settings.DEBUG:
    
    urlpatterns += static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
