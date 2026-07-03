from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone

# Create your models here.

####mj:for saving the state 
class DashboardPreference(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='dashboard_preference')
    
    # Theme preference
    theme = models.CharField(max_length=10, choices=[('light', 'Light'), ('dark', 'Dark')], default='light')
    
    # Sidebar wallpaper settings
    sidebar_bg_enabled = models.BooleanField(default=False)
    sidebar_bg_index = models.IntegerField(default=1)  # 1-6 for the 6 available wallpapers
    
    # Dashboard background (store as base64 or file path)
    dashboard_bg_enabled = models.BooleanField(default=False)
    dashboard_bg_image = models.TextField(blank=True, null=True)  # Store base64 encoded image
    
    # More sidebar state
    more_sidebar_open = models.BooleanField(default=False)
    
    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"Dashboard preferences for {self.user.username}"


class UserWidget(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='widgets')
    widget_id = models.CharField(max_length=50)  # e.g., 'mailFolder', 'calendar', 'todolist'
    is_visible = models.BooleanField(default=True)
    order = models.IntegerField(default=0)  # For future use if you want to save order
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        unique_together = ('user', 'widget_id')
        ordering = ['order', 'created_at']
    
    def __str__(self):
        return f"{self.user.username} - {self.widget_id}"
#####end here save state