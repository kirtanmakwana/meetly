import json
from collections import defaultdict
from channels.generic.websocket import AsyncWebsocketConsumer
from channels.db import database_sync_to_async
from django.contrib.auth.models import User
from .models import ChatRoom, Message,ConnectionTracker

import base64
from cryptography.fernet import Fernet
from .models import UserProfile
from django.utils.html import escape

# Simple encryption utilities for consumers
def get_encryption_key():
    """Get encryption key for chat messages"""
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    
    # Use a consistent password and salt for simplicity
    password = b'E2E_CHAT_SECRET_PASSWORD_FOR_ENCRYPTION'
    salt = b'CHAT_SALT_16BYTE'  # In production, use os.urandom(16)
    
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password))
    return key

def encrypt_message(message):
    """Encrypt message content"""
    try:
        key = get_encryption_key()
        fernet = Fernet(key)
        encrypted = fernet.encrypt(message.encode())
        return base64.urlsafe_b64encode(encrypted).decode()
    except Exception as e:
        print(f"Encryption error: {e}")
        return message

def decrypt_message(encrypted_message):
    """Decrypt message content"""
    try:
        key = get_encryption_key()
        fernet = Fernet(key)
        encrypted_bytes = base64.urlsafe_b64decode(encrypted_message.encode())
        decrypted = fernet.decrypt(encrypted_bytes)
        return decrypted.decode()
    except Exception as e:
        print(f"Decryption error: {e}")
        return encrypted_message

class ChatConsumer(AsyncWebsocketConsumer):
    async def connect(self):
        self.chat_type = self.scope['url_route']['kwargs']['chat_type']
        self.room_id = self.scope['url_route']['kwargs']['room_id']
        self.room_group_name = f'chat_room_{self.room_id}'
        self.user = self.scope['user'] 


        # --- CHANGE 1: INCREMENT ACTIVE USER COUNT ---PP
        ConnectionTracker.increment()
        print(f"User connected. Active connections: {ConnectionTracker.get_active_count()}")
        
        # Join room group
        await self.channel_layer.group_add(
            self.room_group_name,
            self.channel_name
        )
        
        await self.accept()

        # Track that this user has this room open (used to decide 'seen')
        try:
            if not self.user.is_anonymous:
                user_active_rooms[self.user.id].add(str(self.room_id))
        except Exception:
            pass

    async def disconnect(self, close_code):

        # --- CHANGE 2: DECREMENT ACTIVE USER COUNT ---PP
        ConnectionTracker.decrement()
        print(f"User disconnected. Active connections: {ConnectionTracker.get_active_count()}")
        # Leave room group
        await self.channel_layer.group_discard(
            self.room_group_name,
            self.channel_name
        )

        # Remove this room from user's active rooms
        try:
            if not self.user.is_anonymous and self.user.id in user_active_rooms:
                user_active_rooms[self.user.id].discard(str(self.room_id))
                if not user_active_rooms[self.user.id]:
                    del user_active_rooms[self.user.id]
        except Exception:
            pass

    async def receive(self, text_data):
        try:
            print('[WebSocket] Backend received:', text_data)
            text_data_json = json.loads(text_data)
            message_type = text_data_json.get('type', 'chat_message')
            
            if message_type == 'chat_message':
                message = escape(text_data_json['message'])
                username = text_data_json['username']
                user_id = text_data_json['user_id']
                encrypted = text_data_json.get('encrypted', False)
                temp_id = text_data_json.get('tempId')
                
                print(f'[WebSocket] Saving message from user {user_id} in room {self.room_id}:', message)
                
                # Handle encrypted message data
                encrypted_message_data = None
                if encrypted:
                    encrypted_message_data = {
                        'encrypted_message': text_data_json.get('encrypted_message'),
                        'encryption_iv': text_data_json.get('encryption_iv'),
                        'encrypted_session_keys': text_data_json.get('encrypted_session_keys'),
                        'encryption_algorithm': text_data_json.get('encryption_algorithm', 'hybrid-aes-rsa')
                    }
                
                # Save message to database
                message_obj = await self.save_message(user_id, self.room_id, message, encrypted_message_data)
                if message_obj is None:
                    print(f'[WebSocket] Failed to save message from user {user_id}')
                    await self.send(text_data=json.dumps({
                        'type': 'error',
                        'message': 'Failed to save message'
                    }))
                    return
                
                # =================================================================
                #  BROADCAST DELIVERY STATUS TO ALL USERS (INCLUDING SENDER)
                # =================================================================
                await self.channel_layer.group_send(
                    self.room_group_name,
                    {
                        'type': 'delivery_status',
                        'message_id': message_obj.id,
                        'tempId': temp_id,
                        'user_id': message_obj.user.id,
                        'status': 'sent' 
                    }
                )
                print(f'[WebSocket] Broadcasted delivery status to all users')
                # =================================================================
                
                print(f'[WebSocket] Saved message with id {message_obj.id}')
                
                # Prepare message data for broadcasting
                message_data = {
                    'type': 'chat_message',
                    'message': {
                        'id': message_obj.id,
                        'content': '[Encrypted Message]' if encrypted else message,  # Don't broadcast plain text for encrypted messages
                        'user_id': message_obj.user.id,
                        'username': message_obj.user.username,
                        'timestamp': message_obj.timestamp.isoformat(),
                        'file': message_obj.file.url if message_obj.file else None  # <--- ADD THIS LINE                  
                },
                    'encrypted': encrypted,
                    'room_id': self.room_id,
                    'chat_type': self.chat_type,
                    'message_id': message_obj.id,
                    'user_id': message_obj.user.id,
                    'username': message_obj.user.username,
                    'timestamp': message_obj.timestamp.isoformat()
                }
                
                # Add encryption data if message is encrypted
                if encrypted and encrypted_message_data:
                    message_data.update({
                        'encrypted_message': encrypted_message_data['encrypted_message'],
                        'encryption_iv': encrypted_message_data['encryption_iv'],
                        'encrypted_session_keys': encrypted_message_data['encrypted_session_keys'],
                        'encryption_algorithm': encrypted_message_data['encryption_algorithm']
                    })
                
                # --- START OF MODIFICATION ---

                # 1. BROADCAST FULL MESSAGE TO THE ACTIVE CHAT ROOM (existing logic)
                # This ensures the active chat windows get the full message instantly.
                await self.channel_layer.group_send(
                    self.room_group_name,
                    message_data
                )
                print(f'[WebSocket] Broadcasted full message {message_obj.id} to active room group {self.room_group_name}')

                # 2. BROADCAST A LIGHTWEIGHT NOTIFICATION TO INACTIVE USERS (new logic)
                room_members = await self.get_room_members(self.room_id)

                # First: automatically update delivery/read status based on presence and active room
                for member in room_members:
                    if member.id == message_obj.user.id:
                        continue
                    try:
                        # If user is currently viewing this room => mark as read
                        if member.id in user_active_rooms and str(self.room_id) in user_active_rooms[member.id]:
                            updated = await self.mark_messages_read([message_obj.id], member.id)
                            if updated:
                                await self.channel_layer.group_send(
                                    self.room_group_name,
                                    {
                                            'type': 'read_status',
                                            'room_id': str(self.room_id),
                                            'message_ids': [message_obj.id],
                                            'user_id': member.id,
                                            'status': 'read'
                                    }
                                )
                                print(f'[WebSocket] 🔵 Immediate READ status for message {message_obj.id} (User {member.id} in room)')

                        # If user is NOT viewing the room but IS online => mark as delivered
                        elif await self.is_user_online(member.id):
                             success = await self.mark_message_delivered(message_obj.id)
                             if success:
                                 await self.channel_layer.group_send(
                                     self.room_group_name,
                                     {
                                         'type': 'delivery_status',
                                         'message_id': message_obj.id,
                                         'user_id': message_obj.user.id,
                                         'status': 'delivered'
                                     }
                                 )
                                 print(f'[WebSocket] ☑️ Immediate DELIVERED status for message {message_obj.id} (User {member.id} online)')

                    except Exception as e:
                        print(f"Error updating delivery/read for user {member.id}: {e}")

                # Then: notify via personal notification channels (for UI badges/unread counts)
                notification_payload = {
                    'room_id': self.room_id,
                    'chat_type': self.chat_type,
                    'sender_username': message_obj.user.username,
                    'timestamp': message_obj.timestamp.isoformat(),
                    'message_id': message_obj.id,
                    'message_content': message if not encrypted else '[Encrypted Message]'
                }

                for member in room_members:
                    # Don't send a notification to the person who sent the message
                    if member.id != user_id:
                        member_notification_group = f'notifications_user_{member.id}'
                        await self.channel_layer.group_send(
                            member_notification_group,
                            {
                                'type': 'new_message_notification', # Must match the handler in NotificationConsumer
                                'data': notification_payload
                            }
                        )
                        print(f"Sent notification for room {self.room_id} to user {member.id}'s private channel.")
                
                # --- END OF MODIFICATION ---
            
            # ========== ADD THESE NEW HANDLERS ==========
            
            elif message_type == 'message_delivered':
                # Handle delivery receipt
                message_id = text_data_json.get('message_id')
                print(f'[WebSocket] Marking message {message_id} as delivered')
                
                success = await self.mark_message_delivered(message_id)
                
                if success:
                    # Broadcast delivery status to all users in the room
                    await self.channel_layer.group_send(
                        self.room_group_name,
                        {
                            'type': 'delivery_status',
                            'message_id': message_id,
                            'user_id': self.user.id,
                            'status': 'delivered'
                        }
                    )
                    print(f'[WebSocket] Broadcasted delivery status for message {message_id}')
            
            elif message_type == 'messages_read' or message_type == 'mark_chat_read':
                # This block now handles BOTH real-time reads (from scrolling) 
                # AND bulk reads (from opening a chat).

                room_id = text_data_json.get('room_id')
                if not room_id:
                    return

                # Determine which message IDs to mark as read.
                if message_type == 'messages_read':
                    # A specific list of messages became visible.
                    message_ids_to_mark = text_data_json.get('message_ids', [])
                else: # message_type == 'mark_chat_read'
                    # The user opened the chat, so mark ALL unread messages as read.
                    message_ids_to_mark = await self.get_unread_messages_in_room(room_id, self.user.id)

                if not message_ids_to_mark:
                    return

                print(f'[WebSocket] Marking messages as read: {message_ids_to_mark} by user {self.user.id}')
                
                # NEW: First mark messages as delivered (double tick) when chat is opened
                # This happens BEFORE marking as read
                target_chat_type = text_data_json.get('chat_type', self.chat_type)
                target_group_name = f'chat_room_{room_id}'
                
                # Get message senders to send delivery status
                message_senders = await self.get_message_senders(message_ids_to_mark)
                for sender_id in message_senders:
                    if sender_id != self.user.id:  # Don't send to self
                        # Mark each message as delivered in database
                        for msg_id in message_ids_to_mark:
                            await self.mark_message_delivered(msg_id)
                        
                        # Send delivery status to sender's notification channel
                        sender_notification_group = f'notifications_user_{sender_id}'
                        for msg_id in message_ids_to_mark:
                            delivery_event = {
                                'type': 'delivery_status_notification',
                                'message_id': msg_id,
                                'user_id': self.user.id,
                                'status': 'delivered',
                                'room_id': str(room_id)
                            }
                            await self.channel_layer.group_send(
                                sender_notification_group,
                                delivery_event
                            )
                            print(f'[ChatConsumer] 📨 Sent delivery_status (chat opened) to: {sender_notification_group}')
                
                # Step 1: Update the database.
                updated_count = await self.mark_messages_read(message_ids_to_mark, self.user.id)
                
                # Step 2: If any messages were updated, broadcast this back to ALL clients.
                if updated_count > 0:
                    # Send the read_status to the group for the room that was specified
                    # in the request (room_id). The consumer handling the request may be
                    # connected to a different room, so using self.room_group_name can
                    # target the wrong group (observed in logs). Determine target group
                    # based on chat_type if provided, otherwise default to this consumer's chat_type.

                    # Broadcast to room group
                    await self.channel_layer.group_send(
                        target_group_name,
                        {
                            'type': 'read_status',
                            'room_id': str(room_id),
                            'message_ids': message_ids_to_mark,
                            'user_id': self.user.id, # The user who just read the messages
                            'status': 'read'
                        }
                    )
                    print(f'[WebSocket] Broadcasted read_status for {updated_count} messages to group {target_group_name}')
                    
                    # ALSO send to each message sender's personal notification channel
                    for sender_id in message_senders:
                        if sender_id != self.user.id:  # Don't send to self
                            sender_notification_group = f'notifications_user_{sender_id}'
                            read_event = {
                                'type': 'read_status_notification',
                                'room_id': str(room_id),
                                'message_ids': message_ids_to_mark,
                                'user_id': self.user.id,
                                'status': 'read'
                            }
                            await self.channel_layer.group_send(
                                sender_notification_group,
                                read_event
                            )
                            print(f'[ChatConsumer] 📨 Sent read_status to sender notification channel: {sender_notification_group}')
                            print(f'[ChatConsumer] 📦 Event data: {read_event}')



            elif message_type == 'typing_start':
                username = text_data_json['username']
                user_id = text_data_json.get('user_id')
                room_id = text_data_json.get('room_id')
                print(f'[WebSocket] Typing start from {username} (user_id: {user_id}) in room {room_id}, current room: {self.room_id}')
                
                # Only send typing indicator if it's for the current room
                if str(room_id) == str(self.room_id):
                    await self.channel_layer.group_send(
                        self.room_group_name,
                        {
                            'type': 'typing_indicator',
                            'username': username,
                            'user_id': user_id,
                            'typing': True
                        }
                    )
                    print(f'[WebSocket] Sent typing_start to group {self.room_group_name}')
                    # Send global typing notification
                    await self.send_global_typing_notification(username, user_id, True)
                else:
                    print(f'[WebSocket] Ignoring typing_start - room mismatch: {room_id} != {self.room_id}')
            
            elif message_type == 'typing_stop':
                username = text_data_json['username']
                user_id = text_data_json.get('user_id')
                room_id = text_data_json.get('room_id')
                print(f'[WebSocket] Typing stop from {username} (user_id: {user_id}) in room {room_id}, current room: {self.room_id}')
                
                # Only send typing stop if it's for the current room
                if str(room_id) == str(self.room_id):
                    await self.channel_layer.group_send(
                        self.room_group_name,
                        {
                            'type': 'typing_indicator',
                            'username': username,
                            'user_id': user_id,
                            'typing': False
                        }
                    )
                    print(f'[WebSocket] Sent typing_stop to group {self.room_group_name}')
                    # Send global typing stop notification
                    await self.send_global_typing_notification(username, user_id, False)
                else:
                    print(f'[WebSocket] Ignoring typing_stop - room mismatch: {room_id} != {self.room_id}')
            
            # --- WebRTC signaling ---
            elif message_type == 'call_offer':
                await self.channel_layer.group_send(
                    self.room_group_name,
                    {
                        'type': 'call_offer',
                        'offer': text_data_json['offer'],
                        'call_type': text_data_json['call_type'],
                        'room_id': text_data_json['room_id']
                    }
                )
            elif message_type == 'call_answer':
                await self.channel_layer.group_send(
                    self.room_group_name,
                    {
                        'type': 'call_answer',
                        'answer': text_data_json['answer'],
                        'room_id': text_data_json['room_id']
                    }
                )
            elif message_type == 'call_ice_candidate':
                await self.channel_layer.group_send(
                    self.room_group_name,
                    {
                        'type': 'call_ice_candidate',
                        'candidate': text_data_json['candidate'],
                        'room_id': text_data_json['room_id']
                    }
                )
            elif message_type == 'call_reject':
                await self.channel_layer.group_send(
                    self.room_group_name,
                    {
                        'type': 'call_reject',
                        'room_id': text_data_json['room_id']
                    }
                )
            elif message_type == 'call_end':
                await self.channel_layer.group_send(
                    self.room_group_name,
                    {
                        'type': 'call_end',
                        'room_id': text_data_json['room_id']
                    }
                )
                
        except Exception as e:
            print(f"WebSocket error: {e}")

    async def chat_message(self, event):
        # Send message to WebSocket with all encryption data
        await self.send(text_data=json.dumps(event))

    # ========== ADD THESE NEW EVENT HANDLERS ==========
    
    async def delivery_status(self, event):
       print(f'[WebSocket] Sending delivery_status for message {event["message_id"]} to user {self.user.id}')
       payload = {
           'type': 'delivery_status',
           'message_id': event['message_id'],
           'user_id': event['user_id'],
           'status': event['status']
       }
       if 'tempId' in event and event['tempId']:
           payload['tempId'] = event['tempId']
       await self.send(text_data=json.dumps(payload))

        # # --- START FIX ---
        
        # # Create the base payload
        # payload = {
        #     'type': 'delivery_status',
        #     'message_id': event['message_id'],
        #     'user_id': event['user_id'],
        #     'status': event['status']
        # }
        
        # # IMPORTANT: Pass the tempId back to the client if it exists
        # if 'tempId' in event and event['tempId']:
        #     payload['tempId'] = event['tempId']
            
        # await self.send(text_data=json.dumps(payload))
        
        # # --- END FIX ---
    
    async def read_status(self, event):
        """Handler for read status events"""
        print(f'[WebSocket] Sending read_status for messages {event["message_ids"]} to user {self.user.id}')
        await self.send(text_data=json.dumps({
            'type': 'read_status',
            'message_ids': event['message_ids'],
            'user_id': event['user_id'],
            'status': event['status']
        }))
    
    async def message_edit(self, event):
        """Handler for message edit events"""
        await self.send(text_data=json.dumps({
            'type': 'message_edit',
            'message_id': event['message_id'],
            'content': event['content'],
            'room_id': event.get('room_id')
        }))
    
    async def message_highlight(self, event):
        """Handler for message highlight events"""
        await self.send(text_data=json.dumps({
            'type': 'message_highlight',
            'message_id': event['message_id'],
            'is_highlighted': event['is_highlighted'],
            'user_id': event.get('user_id')
        }))
    
    # ========== END NEW EVENT HANDLERS ==========

    async def typing_indicator(self, event):
        # Send typing indicator to WebSocket
        await self.send(text_data=json.dumps({
            'type': 'typing_start' if event.get('typing') else 'typing_stop',
            'username': event.get('username'),
            'user_id': event.get('user_id'),
            'room_id': self.room_id
        }))

    # --- WebRTC signaling handlers ---
    async def call_offer(self, event):
        await self.send(text_data=json.dumps({
            'type': 'call_offer',
            'offer': event['offer'],
            'call_type': event['call_type'],
            'room_id': event['room_id']
        }))

    async def call_answer(self, event):
        await self.send(text_data=json.dumps({
            'type': 'call_answer',
            'answer': event['answer'],
            'room_id': event['room_id']
        }))

    async def call_ice_candidate(self, event):
        await self.send(text_data=json.dumps({
            'type': 'call_ice_candidate',
            'candidate': event['candidate'],
            'room_id': event['room_id']
        }))

    async def call_reject(self, event):
        await self.send(text_data=json.dumps({
            'type': 'call_reject',
            'room_id': event['room_id']
        }))

    async def call_end(self, event):
        await self.send(text_data=json.dumps({
            'type': 'call_end',
            'room_id': event['room_id']
        }))


     # ========== ADD THESE DATABASE HELPER METHODS ==========
    
    @database_sync_to_async
    def mark_message_delivered(self, message_id):
        """Mark a single message as delivered"""
        try:
            from django.utils import timezone
            message = Message.objects.get(id=message_id)
            
            if not message.is_delivered:
                message.is_delivered = True
                message.delivered_at = timezone.now()
                message.save(update_fields=['is_delivered', 'delivered_at'])
                print(f'[DB] Message {message_id} marked as delivered')
                return True
            return False
        except Message.DoesNotExist:
            print(f'[DB] Message {message_id} not found')
            return False
    
    @database_sync_to_async
    def mark_messages_read(self, message_ids, reader_user_id):
        """Mark multiple messages as read"""
        try:
            from django.utils import timezone
            
            # Only mark messages that:
            # 1. Are in the provided list
            # 2. Are not already read
            # 3. Were NOT sent by the reader (don't mark own messages as read)
            updated = Message.objects.filter(
                id__in=message_ids,
                is_read=False
            ).exclude(
                user_id=reader_user_id
            ).update(
                is_read=True,
                is_delivered=True,  # Ensure delivered is also set
                read_at=timezone.now()
            )
            
            print(f'[DB] Marked {updated} messages as read by user {reader_user_id}')
            return updated
        except Exception as e:
            print(f'[DB] Error marking messages as read: {e}')
            return 0
    
    # ========== END DATABASE HELPER METHODS ==========
    @database_sync_to_async
    def get_unread_messages_in_room(self, room_id, reader_user_id):
        """Get all unread message IDs in a room"""
        try:
            message_ids = list(
                Message.objects.filter(
                    room_id=room_id,
                    is_read=False
                ).exclude(
                    user_id=reader_user_id
                ).values_list('id', flat=True)
            )
            return message_ids
        except Exception as e:
            print(f'[DB] Error getting unread messages: {e}')
            return []
    @database_sync_to_async
    def save_message(self, user_id, room_id, message, encrypted_message_data=None):
        try:
            user = User.objects.get(id=user_id)
            room = ChatRoom.objects.get(id=room_id)
            
            # Handle hybrid encryption
            if encrypted_message_data:
                # Store the encrypted message data as JSON in encrypted_content field
                import json
                encrypted_content = json.dumps(encrypted_message_data)
                
                # Create message with hybrid encryption
                msg = Message.objects.create(
                    user=user, 
                    room=room, 
                    content=message if message else "[Encrypted Message]",  # FIX: Handle empty content
                    encrypted_content=encrypted_content,
                    is_encrypted=True,
                    encryption_iv=encrypted_message_data.get('encryption_iv', ''),
                    sender_key_fingerprint='hybrid-rsa-aes',
                    encryption_version=2,
                    # IMPORTANT: Set initial delivery status
                    is_delivered=False,
                    is_read=False
                )
            else:
                # Fallback to simple encryption for compatibility
                encrypted_content = encrypt_message(message) if message else ''
                
                msg = Message.objects.create(
                    user=user, 
                    room=room, 
                    content=message if message else "[Message]",  # FIX: Handle empty content
                    encrypted_content=encrypted_content,
                    is_encrypted=True,
                    encryption_iv='simple',
                    sender_key_fingerprint='default',
                    encryption_version=1,
                    # IMPORTANT: Set initial delivery status
                    is_delivered=False,
                    is_read=False
                )
            

            return msg
        except (User.DoesNotExist, ChatRoom.DoesNotExist) as e:
            print(f"Database error: {e}")
            return None


    async def send_global_typing_notification(self, username, user_id, is_typing):
        """Send typing notification to all users who have access to this chat"""
        room = await self.get_room_by_id(self.room_id)
        if room:
            room_participants = await self.get_room_participants(room)
            
            for participant in room_participants:
                if participant.id != user_id:  # Don't send to the typing user
                    await self.channel_layer.group_send(
                        f'user_{participant.id}_notifications',
                        {
                            'type': 'typing_notification',
                            'room_id': str(self.room_id),
                            'room_type': self.chat_type,
                            'username': username,
                            'typing': is_typing
                        }
                    )

    @database_sync_to_async
    def get_room_participants(self, room):
        """Get all participants of a chat room"""
        return list(room.members.all())

    @database_sync_to_async
    def get_room_by_id(self, room_id):
        """Get room object by ID"""
        try:
            return ChatRoom.objects.get(id=room_id)
        except ChatRoom.DoesNotExist:
            return None
        
    @database_sync_to_async
    def get_room_members(self, room_id):
        """Get all members of a chat room"""
        try:
            # We must import the model inside the async function
            # because database access happens in a different thread.
            from .models import ChatRoom
            room = ChatRoom.objects.get(id=room_id)
            return list(room.members.all())
        except ChatRoom.DoesNotExist:
            return []

    @database_sync_to_async
    def is_user_online(self, user_id):
        """Return True if user's profile shows them online"""
        try:
            return UserProfile.objects.get(user_id=user_id).is_online
        except Exception:
            return False

    @database_sync_to_async
    def get_message_senders(self, message_ids):
        """Get unique sender IDs for the given messages"""
        try:
            sender_ids = Message.objects.filter(
                id__in=message_ids
            ).values_list('user_id', flat=True).distinct()
            sender_list = list(sender_ids)
            print(f'[DB] 📋 Message senders for messages {message_ids}: {sender_list}')
            return sender_list
        except Exception as e:
            print(f'[DB] ❌ Error getting message senders: {e}')
            return []






active_users = {}

# Map user_id -> set of active room_ids (as strings)
user_active_rooms = defaultdict(set)

class CallConsumer(AsyncWebsocketConsumer):
    async def connect(self):
        self.username = None
        user = self.scope["user"]

        if user.is_authenticated:
            self.username = user.username
            active_users[self.username] = self.channel_name

            await self.accept()

            # Optional: Inform frontend that registration was successful
            await self.send(text_data=json.dumps({
                "action": "register-success",
                "name": self.username
            }))
        else:
            await self.close()


    async def disconnect(self, close_code):
        if self.username in active_users:
            del active_users[self.username]

    async def receive(self, text_data):
        data = json.loads(text_data)
        action = data.get("action")

        if action == "register":
            name = data.get("name")
            if name in active_users:
                await self.send(text_data=json.dumps({
                    "action": "register-failed",
                    "message": "Username already taken"
                }))
            else:
                self.username = name
                active_users[name] = self.channel_name
                await self.send(text_data=json.dumps({
                    "action": "register-success",
                    "name": name
                }))

        elif action == "call-user":
            target = data.get("target")
            call_type = data.get("callType", "video")  # default is video
            if target in active_users:
                await self.channel_layer.send(
                    active_users[target],
                    {
                        "type": "send.message",
                        "message": {
                            "action": "incoming-call",
                            "from": self.username,
                            "callType": call_type
                        }
                    }
                )

        elif action == "offer":
            target = data.get("target")
            if target in active_users:
                await self.channel_layer.send(
                    active_users[target],
                    {
                        "type": "send.message",
                        "message": {
                            "action": "offer",
                            "from": self.username,
                            "offer": data.get("offer")
                        }
                    }
                )

        elif action == "answer":
            target = data.get("target")
            if target in active_users:
                await self.channel_layer.send(
                    active_users[target],
                    {
                        "type": "send.message",
                        "message": {
                            "action": "answer",
                            "from": self.username,
                            "answer": data.get("answer")
                        }
                    }
                )

        elif action == "ice-candidate":
            target = data.get("target")
            if target in active_users:
                await self.channel_layer.send(
                    active_users[target],
                    {
                        "type": "send.message",
                        "message": {
                            "action": "ice-candidate",
                            "candidate": data.get("candidate")
                        }
                    }
                )

        elif action == "reject-call":
            target = data.get("from")
            if target in active_users:
                await self.channel_layer.send(
                    active_users[target],
                    {
                        "type": "send.message",
                        "message": {
                            "action": "call-rejected",
                            "by": self.username
                        }
                    }
                )

        elif action == "hang-up":
            target = data.get("target")
            if target in active_users:
                await self.channel_layer.send(
                    active_users[target],
                    {
                        "type": "send.message",
                        "message": {
                            "action": "hang-up",
                            "from": self.username
                        }
                    }
                )

    async def send_message(self, event):
        await self.send(text_data=json.dumps(event["message"]))

import json
from channels.generic.websocket import AsyncJsonWebsocketConsumer
from channels.db import database_sync_to_async
from django.contrib.auth import get_user_model

User = get_user_model()

# A simple in-memory store for online users (for demonstration)
# In production, use Redis or a similar caching service.
online_users = set()

class PresenceConsumer(AsyncJsonWebsocketConsumer):
    """Handles user presence (online/offline status) updates"""
    async def connect(self):
        self.user = self.scope["user"]
        if self.user.is_anonymous:
            await self.close()
            return

        await self.accept()

        # Define a group name for all users to receive presence updates
        self.group_name = "global_presence"

        # Join the group
        await self.channel_layer.group_add(self.group_name, self.channel_name)

        print(f"--- USER {self.user.username} CONNECTED to PresenceConsumer ---")

        # Mark user as online and notify others
        await self.update_user_status(self.user.id, "online")

    async def disconnect(self, close_code):
        if hasattr(self, "group_name"):
            print(f"--- USER {self.user.username} DISCONNECTED from PresenceConsumer ---")
            # Mark user as offline and notify others
            await self.update_user_status(self.user.id, "offline")

            # Leave the group
            await self.channel_layer.group_discard(self.group_name, self.channel_name)

    # This method is called when a presence_update message is broadcast to the group
    async def presence_update(self, event):
        print(f"--- Sending 'presence_update' to client {self.user.username}: {event} ---")
        # Send the message down to the WebSocket client (the frontend)
        await self.send_json(event)

    async def update_user_status(self, user_id, status):
        print(f"--- Broadcasting status for user {user_id}: {status} ---")
        # Update user status in the database (or cache)
        await self.set_user_online_status_in_db(user_id, status == "online")

        # Broadcast the status change to all clients in the group
        await self.channel_layer.group_send(
            self.group_name,
            {
                "type": "presence_update",  # This must match the handler method name
                "user_id": user_id,
                "status": status,
            },
        )

    @database_sync_to_async
    def set_user_online_status_in_db(self, user_id, is_online):
        # Your logic to update the User model or a related Profile model
        # For example:
        UserProfile.objects.filter(user_id=user_id).update(is_online=is_online)

# In chat/consumers.py

# In chat/consumers.py

class NotificationConsumer(AsyncWebsocketConsumer):
    async def connect(self):
        self.user = self.scope['user']
        if self.user.is_anonymous:
            await self.close()
            return

        # Every user gets their own private notification group
        # Fix: Consistent naming with ChatConsumer
        self.notification_group_name = f'notifications_user_{self.user.id}'

        await self.channel_layer.group_add(
            self.notification_group_name,
            self.channel_name
        )
        await self.accept()
        print(f"User {self.user.id} connected to personal notification channel.")

    async def disconnect(self, close_code):
        if hasattr(self, 'notification_group_name'):
            await self.channel_layer.group_discard(
                self.notification_group_name,
                self.channel_name
            )
            print(f"User {self.user.id} disconnected from personal notification channel.")

    # This handler is called when a notification is sent to the user's group
    async def new_message_notification(self, event):
        # Simply forward the notification data to the client
        await self.send(text_data=json.dumps({
            'type': 'new_message',
            'data': event['data']
        }))
        
    async def typing_notification(self, event):
        await self.send(text_data=json.dumps(event))

    # Add handlers for delivery/read receipts if needed here too
    async def delivery_status_notification(self, event):
        await self.send(text_data=json.dumps(event))

    async def read_status_notification(self, event):
        await self.send(text_data=json.dumps(event))