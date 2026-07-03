from django.urls import path, include
from rest_framework.routers import DefaultRouter
from . import views  # Add this import
from .views import (
    dashboard_home, 
    api_dashboard_data, 
    api_profile, 
    logout_view, 
)

app_name = 'dashboard'

urlpatterns = [
    # Web Views
    path('', views.dashboard_home, name='home'),
    
    # API Views
    path('api/data/', views.api_dashboard_data, name='api_data'),
    path('api/profile/', views.api_profile, name='api_profile'),
    path('logout/', logout_view, name='logout'),
    path('api/dashboard-data/', views.api_dashboard_data, name='api_dashboard_data'),
    path('api/active-users/', views.get_active_users_api, name='active_users_api'),
    path('api/preferences/', views.dashboard_preferences, name='dashboard_preferences'),
    path('api/widgets/', views.user_widgets, name='user_widgets'),

    # Stub endpoints for features not yet implemented (prevents 404 spam)
    path('api/full-directory/', views.api_full_directory, name='api_full_directory'),
    path('api/ews-mails/', views.api_stub_empty, name='api_ews_mails'),
    path('api/calendar-events/', views.api_stub_empty, name='api_calendar_events'),
    path('api/todos/', views.api_stub_empty, name='api_todos'),
]
