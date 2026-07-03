from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone
import json


class UserProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    avatar = models.ImageField(upload_to='avatars/', blank=True, null=True)
    is_online = models.BooleanField(default=False)
    last_seen = models.DateTimeField(default=timezone.now)
    # This field will store the password-encrypted private key
    encrypted_key_backup = models.TextField(blank=True, null=True)
    
    # New registration fields
    room_number = models.CharField(max_length=50, blank=True, null=True)
    department = models.CharField(max_length=100, blank=True, null=True)
    emp_id = models.CharField(max_length=50, blank=True, null=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    mobile_number = models.CharField(max_length=20, blank=True, null=True)
    is_approved = models.BooleanField(default=False)
    
    def __str__(self):
        return f"{self.user.username} Profile"

class UserCrypto(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='crypto_profile')
    public_key = models.TextField()  # JWK format
    key_fingerprint = models.CharField(max_length=128, unique=True)
    key_version = models.IntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_active = models.BooleanField(default=True)
    
    def get_public_key_json(self):
        try:
            return json.loads(self.public_key)
        except json.JSONDecodeError:
            return None

class ChatRoom(models.Model):
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(User, on_delete=models.CASCADE, related_name='created_chat_rooms', null=True, blank=True)
    members = models.ManyToManyField(User, related_name='chat_rooms', blank=True)
    is_group = models.BooleanField(default=False)
    is_deleted = models.BooleanField(default=False)
    deleted_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='deleted_chats')
    deleted_at = models.DateTimeField(null=True, blank=True)
    
    def __str__(self):
        return self.name
    
    @property
    def last_message(self):
        return self.messages.last()
    
    @property
    def is_owner(self, user):
        return self.created_by == user

class Message(models.Model):
    room = models.ForeignKey(ChatRoom, on_delete=models.CASCADE, related_name='messages')
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)  # Allow null for system messages
    content = models.TextField()  # This will store encrypted content or plain content for system messages
    encrypted_content = models.TextField(blank=True, default='')  # Store encrypted message content
    encryption_iv = models.CharField(max_length=255, blank=True, default='')  # Initialization vector for AES-GCM
    sender_key_fingerprint = models.CharField(max_length=128, blank=True, default='')  # Sender's key fingerprint
    encryption_version = models.IntegerField(default=1)  # Encryption version for future upgrades
    is_encrypted = models.BooleanField(default=False)  # Flag to indicate if message is encrypted (False for existing messages)
    file = models.FileField(upload_to='uploads/', blank=True, null=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    is_read = models.BooleanField(default=False)
    read_at = models.DateTimeField(null=True, blank=True)
    
    # ADD THESE NEW FIELDS FOR DELIVERY STATUS
    is_delivered = models.BooleanField(default=False)
    delivered_at = models.DateTimeField(null=True, blank=True)
    delete_after_hours = models.IntegerField(default=0)
    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(null=True, blank=True)
    deleted_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='deleted_messages')
    highlighted_at = models.DateTimeField(blank=True, null=True)
    highlighted_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='highlighted_messages')
    is_highlighted = models.BooleanField(default=False)
    is_system_message = models.BooleanField(default=False)  # Flag for system messages
    
    class Meta:
        ordering = ['timestamp']
    
    def __str__(self):
        if self.is_system_message:
            return f"System: {self.content[:50]}"
        elif self.is_encrypted:
            return f"{self.user.username}: [Encrypted Message]"
        return f"{self.user.username}: {self.content[:50]}"
    
    def get_display_content(self):
        """Return content for display - encrypted messages show placeholder"""
        if self.is_system_message:
            return self.content
        elif self.is_encrypted:
            return self.encrypted_content if self.encrypted_content else "[Encrypted Message]"
        return self.content
    
    class Meta:
        ordering = ['timestamp']
    
    def __str__(self):
        if self.is_system_message:
            return f"System: {self.content[:50]}"
        return f"{self.user.username}: {self.content[:50]}"

class FavoriteChat(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='favorite_chats')
    chat_room = models.ForeignKey(ChatRoom, on_delete=models.CASCADE, related_name='favorited_by')
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        unique_together = ['user', 'chat_room']
    
    def __str__(self):
        return f"{self.user.username} - {self.chat_room.name}"

class IndividualChatClear(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='cleared_chats')
    chat_room = models.ForeignKey(ChatRoom, on_delete=models.CASCADE, related_name='cleared_by_users')
    cleared_at = models.DateTimeField(auto_now_add=True)
    last_message_id = models.IntegerField(default=0)
    
    class Meta:
        unique_together = ['user', 'chat_room']
    
    def __str__(self):
        return f"{self.user.username} - {self.chat_room.name} (cleared at {self.cleared_at})"

class Feedback(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='feedbacks')
    message = models.TextField()
    is_solved = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return f"Feedback by {self.user.username} - {'Solved' if self.is_solved else 'Pending'}"

class Note(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='notes')
    title = models.CharField(max_length=200)
    content = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"Note by {self.user.username}: {self.title}"

class ArchivedChat(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='archived_chats')
    chat_room = models.ForeignKey(ChatRoom, on_delete=models.CASCADE, related_name='archived_by_users')
    archived_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        unique_together = ['user', 'chat_room']
    
    def __str__(self):
        return f"{self.user.username} archived {self.chat_room.name}"

    
# Add this to your models.py if it doesn't exist:

class ConnectionTracker:
    """Utility class to track active connections"""
    _active_count = 0
    
    @classmethod
    def increment(cls):
        cls._active_count += 1
        return cls._active_count
    
    @classmethod
    def decrement(cls):
        cls._active_count = max(0, cls._active_count - 1)
        return cls._active_count
    
    @classmethod
    def get_active_count(cls):
        return cls._active_count