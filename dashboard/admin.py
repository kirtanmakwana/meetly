from django.contrib import admin
from .models import DashboardPreference, UserWidget

@admin.register(DashboardPreference)
class DashboardPreferenceAdmin(admin.ModelAdmin):
    list_display = ('user', 'theme', 'sidebar_bg_enabled', 'dashboard_bg_enabled')

@admin.register(UserWidget)
class UserWidgetAdmin(admin.ModelAdmin):
    list_display = ('user', 'widget_id', 'is_visible', 'order')