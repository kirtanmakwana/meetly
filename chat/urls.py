from django.urls import path,include
from . import views
from . import crypto_views
# from .views import mail_view
from dashboard.views import logout_view


urlpatterns = [
    path('', views.login_view, name='login'),
    path('login/', views.login_view, name='login'),
    path('register/', views.register_view, name='register'),
    path('chat/', views.chat_home, name='chat_home'),
    path('logout/', logout_view, name='logout'),

    

    # API endpoints
    path('api/user/me/', views.api_user_me, name='api_user_me'),
    path('api/chats/', views.api_chats, name='api_chats'),
    path('api/chats/<int:chat_id>/messages/', views.api_chat_messages, name='api_chat_messages'),
    path('api/users/online/', views.api_users_online, name='api_users_online'),
    path('api/user/profile/', views.api_user_profile, name='api_user_profile'),
    path('api/notifications/', views.api_notifications, name='api_notifications'),

    
    # Chat management endpoints
    path('api/chats/<int:chat_id>/delete/', views.api_delete_chat, name='api_delete_chat'),
    path('api/chats/<int:chat_id>/favorite/', views.api_toggle_favorite, name='api_toggle_favorite'),
    path('api/chats/<int:chat_id>/clear/', views.api_clear_chat, name='api_clear_chat'),
    path('api/users/<int:user_id>/profile/', views.api_view_profile, name='api_view_profile'),
    
    # Search endpoints
    
    # Search endpoints
    path('api/chats/<int:chat_id>/search/', views.api_search_chat_content, name='api_search_chat_content'),
    path('api/groups/<int:group_id>/search/', views.api_search_group_content, name='api_search_group_content'),
    path('api/search/people/', views.api_search_people, name='api_search_people'),
    
    # Group endpoints
    path('api/groups/', views.api_create_group, name='api_create_group'),
    path('api/groups/<int:group_id>/messages/', views.api_group_messages, name='api_group_messages'),
    path('api/groups/<int:group_id>/info/', views.api_group_info, name='api_group_info'),
    path('api/groups/<int:group_id>/modify/', views.api_modify_group, name='api_modify_group'),
    path('api/groups/<int:group_id>/delete/', views.api_delete_group, name='api_delete_group'),
    path('api/groups/<int:group_id>/leave/', views.api_leave_group, name='api_leave_group'),
    path('api/groups/<int:group_id>/add-members/', views.api_add_group_members, name='api_add_group_members'),
    path('api/groups/<int:group_id>/remove-member/', views.api_remove_group_member, name='api_remove_group_member'),
    
    # Message management endpoints
    path('api/messages/<int:message_id>/highlight/', views.api_highlight_message, name='api_highlight_message'),
    path('api/messages/<int:message_id>/edit/', views.api_edit_message, name='api_edit_message'),
    path('api/messages/<int:message_id>/delete/', views.api_delete_message, name='api_delete_message'),
    path('api/messages/<int:message_id>/file-encryption-data/', views.api_message_file_encryption_data, name='api_message_file_encryption_data'),
    path('api/user/change-password/', views.api_change_password, name='api_change_password'),

    # Crypto endpoints
    path('api/crypto/store-public-key/', crypto_views.store_public_key, name='store_public_key'),
    path('api/crypto/public-key/<int:user_id>/', crypto_views.get_public_key, name='get_public_key'),
    path('api/crypto/room-keys/<int:room_id>/', crypto_views.get_room_public_keys, name='get_room_public_keys'),

     # === ADD THESE TWO LINES FOR THE KEY BACKUP API ===
    path('api/crypto/store-key-backup/', crypto_views.store_key_backup, name='store_key_backup'),
    path('api/crypto/get-key-backup/', crypto_views.get_key_backup, name='get_key_backup'),

    # Active users API (for login)
    path('api/active-users/', views.get_active_users_api_login, name='active_users_api'),
    # MJ: API for total users (for login page)
    path('api/total-users/', views.api_total_users_login, name='api_total_users'),

    # path('mail/', mail_view, name='mail'),


    # Admin API
    path('api/admin/users/', views.api_admin_users, name='api_admin_users'),
    path('api/admin/users/<int:user_id>/approve/', views.api_admin_approve_user, name='api_admin_approve_user'),
    path('api/admin/feedback/<int:feedback_id>/solve/', views.api_admin_solve_feedback, name='api_admin_solve_feedback'),
    
    # Modules API
    path('api/feedback/', views.api_feedback, name='api_feedback'),
    path('api/notes/', views.api_notes, name='api_notes'),
    path('api/notes/<int:note_id>/', views.api_note_detail, name='api_note_detail'),
    path('api/chats/<int:chat_id>/archive/', views.api_archive_chat, name='api_archive_chat'),
]
