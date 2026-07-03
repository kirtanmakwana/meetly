from django.contrib import admin
from .models import UserProfile, ChatRoom, Message, FavoriteChat, IndividualChatClear
# Register your models here.


@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'avatar', 'is_online', 'last_seen')
    search_fields = ('user__username',)
    list_filter = ('is_online', 'last_seen')


@admin.register(ChatRoom)
class ChatRoomAdmin(admin.ModelAdmin):
    list_display = ('id', 'name', 'description', 'created_at', 'created_by', 'is_group', 'is_deleted', 'deleted_by', 'deleted_at')
    search_fields = ('name', 'description', 'created_by__username', 'deleted_by__username')
    list_filter = ('is_group', 'is_deleted', 'created_at')
    filter_horizontal = ('members',)


@admin.register(Message)
class MessageAdmin(admin.ModelAdmin):
    list_display = ('id', 'room', 'user', 'content_preview', 'timestamp', 'is_read', 'is_deleted', 'is_highlighted', 'is_system_message')
    search_fields = ('content', 'user__username', 'room__name')
    list_filter = ('is_read', 'is_deleted', 'is_highlighted', 'is_system_message', 'timestamp')
    
    def content_preview(self, obj):
        return obj.content[:50] + "..." if len(obj.content) > 50 else obj.content
    content_preview.short_description = 'Content Preview'


@admin.register(FavoriteChat)
class FavoriteChatAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'chat_room', 'created_at')
    search_fields = ('user__username', 'chat_room__name')
    list_filter = ('created_at',)


@admin.register(IndividualChatClear)
class IndividualChatClearAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'chat_room', 'cleared_at', 'last_message_id')
    search_fields = ('user__username', 'chat_room__name')
    list_filter = ('cleared_at',)