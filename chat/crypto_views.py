# # chat/crypto_views.py

# import json
# import hashlib
# from django.utils import timezone
# from rest_framework.decorators import api_view, permission_classes
# from rest_framework.permissions import IsAuthenticated
# from rest_framework.response import Response
# from rest_framework import status

# # Make sure to import all necessary models
# from .models import UserProfile, UserCrypto, ChatRoom, User

# # ======================================================================
# # === THIS IS THE CORRECTED AND FINAL VERSION OF YOUR FILE           ===
# # ======================================================================

# @api_view(['POST'])
# @permission_classes([IsAuthenticated])
# def store_public_key(request):
#     """Store user's public key - Fixed version with update_or_create"""
#     try:
#         print(f"[store_public_key] Request from user: {request.user.username}")
#         print(f"[store_public_key] Request method: {request.method}")
#         print(f"[store_public_key] Content-Type: {request.content_type}")
        
#         # Use request.data instead of json.loads(request.body) with DRF
#         data = request.data
#         public_key_jwk = data.get('publicKey')
        
#         print(f"[store_public_key] Received public key data: {bool(public_key_jwk)}")
        
#         if not public_key_jwk:
#             return Response({'error': 'Public key is required'}, status=status.HTTP_400_BAD_REQUEST)
        
#         # Generate fingerprint from public key (consistent serialization)
#         key_string = json.dumps(public_key_jwk, sort_keys=True, separators=(',', ':'))
#         fingerprint = hashlib.sha256(key_string.encode()).hexdigest()
        
#         print(f"[store_public_key] Generated fingerprint: {fingerprint[:16]}...")
        
#         # === FIX: Use update_or_create instead of get_or_create ===
#         # This prevents UNIQUE constraint errors by updating existing records
#         crypto_profile, created = UserCrypto.objects.update_or_create(
#             user=request.user,
#             defaults={
#                 'public_key': key_string,
#                 'key_fingerprint': fingerprint,
#                 'key_version': 1,
#                 'is_active': True,
#                 'updated_at': timezone.now()
#             }
#         )
        
#         # If updating existing record, increment version
#         if not created:
#             crypto_profile.key_version += 1
#             crypto_profile.save()
        
#         # Refresh from database to get the actual key_version value
#         crypto_profile.refresh_from_db()
        
#         print(f"[store_public_key] {'Created' if created else 'Updated'} key for user {request.user.username}")
        
#         return Response({
#             'status': 'success',
#             'message': 'Public key stored successfully',
#             'fingerprint': fingerprint,
#             'version': crypto_profile.key_version,
#             'created': created
#         })
        
#     except Exception as e:
#         print(f"[store_public_key] Unexpected error: {e}")
#         # Handle specific constraint errors just in case
#         if 'UNIQUE constraint' in str(e):
#             return Response({
#                 'error': 'Key fingerprint conflict - please regenerate your keys'
#             }, status=status.HTTP_409_CONFLICT)
#         return Response({'error': 'Internal server error'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
# @api_view(['POST'])
# @permission_classes([IsAuthenticated])
# def store_key_backup(request):
#     """
#     Handles the POST request to store the user's encrypted PRIVATE key backup.
#     """
#     try:
#         data = request.data
#         encrypted_key = data.get('keyData')

#         if not encrypted_key:
#             return Response({'error': 'No keyData provided'}, status=status.HTTP_400_BAD_REQUEST)

#         # Use get_or_create for the UserProfile model, as it's a general profile.
#         profile, created = UserProfile.objects.get_or_create(user=request.user)

#         profile.encrypted_key_backup = encrypted_key
#         profile.save()

#         return Response({'status': 'success', 'message': 'Key backup stored successfully.'}, status=status.HTTP_200_OK)

#     except Exception as e:
#         print(f"[store_key_backup] Unexpected error: {e}")
#         return Response({'error': f'An unexpected error occurred: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


# @api_view(['GET'])
# @permission_classes([IsAuthenticated])
# def get_key_backup(request):
#     """
#     Handles the GET request to retrieve the user's encrypted private key backup.
#     """
#     try:
#         profile = UserProfile.objects.get(user=request.user)

#         if profile.encrypted_key_backup:
#             return Response({'keyData': profile.encrypted_key_backup}, status=status.HTTP_200_OK)
#         else:
#             return Response({'error': 'No key backup found for this user.'}, status=status.HTTP_404_NOT_FOUND)

#     except UserProfile.DoesNotExist:
#         return Response({'error': 'No user profile found, so no key backup exists.'}, status=status.HTTP_404_NOT_FOUND)
#     except Exception as e:
#         print(f"[get_key_backup] Unexpected error: {e}")
#         return Response({'error': f'An unexpected error occurred: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


# @api_view(['GET'])
# @permission_classes([IsAuthenticated])
# def get_public_key(request, user_id):
#     """Get public key for a specific user"""
#     try:
#         user = User.objects.get(id=user_id)
#         crypto_profile = UserCrypto.objects.filter(user=user, is_active=True).first()
        
#         if not crypto_profile:
#             return Response({'error': 'User has no active public key'}, status=status.HTTP_404_NOT_FOUND)
        
#         return Response({
#             'publicKey': crypto_profile.get_public_key_json(),
#             'fingerprint': crypto_profile.key_fingerprint,
#             'version': crypto_profile.key_version,
#             'username': user.username
#         })
        
#     except User.DoesNotExist:
#         return Response({'error': 'User not found'}, status=status.HTTP_404_NOT_FOUND)

# @api_view(['GET'])
# @permission_classes([IsAuthenticated])
# def get_room_public_keys(request, room_id):
#     """Get public keys for all members of a chat room"""
#     try:
#         room = ChatRoom.objects.get(id=room_id)
        
#         if not room.members.filter(id=request.user.id).exists():
#             return Response({'error': 'You are not a member of this room'}, status=status.HTTP_403_FORBIDDEN)
        
#         members_keys = []
#         for member in room.members.all():
#             crypto_profile = UserCrypto.objects.filter(user=member, is_active=True).first()
#             if crypto_profile:
#                 members_keys.append({
#                     'userId': member.id,
#                     'username': member.username,
#                     'publicKey': crypto_profile.get_public_key_json(),
#                     'fingerprint': crypto_profile.key_fingerprint,
#                 })
        
#         return Response({'roomId': room_id, 'members': members_keys})
        
#     except ChatRoom.DoesNotExist:
#         return Response({'error': 'Chat room not found'}, status=status.HTTP_404_NOT_FOUND)

# # (You can add your other crypto views like verify_key_fingerprint etc. here if needed)

# MAIL/chat/crypto_views.py
# Corrected and finalized version.

# MAIL/chat/crypto_views.py
# FINAL and COMPLETE version with key backup logic.

import json
import hashlib
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework import status
from .models import UserProfile, UserCrypto, ChatRoom, User

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def store_public_key(request):
    """Stores or updates a user's public key."""
    try:
        public_key_jwk = request.data.get('publicKey')
        if not public_key_jwk:
            return Response({'error': 'Public key is required'}, status=status.HTTP_400_BAD_REQUEST)

        key_string = json.dumps(public_key_jwk, sort_keys=True, separators=(',', ':'))
        fingerprint = hashlib.sha256(key_string.encode()).hexdigest()

        crypto_profile, created = UserCrypto.objects.update_or_create(
            user=request.user,
            defaults={
                'public_key': key_string,
                'key_fingerprint': fingerprint,
                'is_active': True,
                'updated_at': timezone.now()
            }
        )

        if not created:
            crypto_profile.key_version += 1
            crypto_profile.save()
        
        crypto_profile.refresh_from_db()

        return Response({
            'status': 'success',
            'message': f"Public key {'stored' if created else 'updated'} successfully",
            'fingerprint': fingerprint,
            'version': crypto_profile.key_version
        }, status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)
    except Exception as e:
        return Response({'error': f'An unexpected error occurred: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def store_key_backup(request):
    """Stores the user's password-encrypted private key backup."""
    try:
        encrypted_key_data = request.data.get('keyData')
        if not encrypted_key_data:
            return Response({'error': 'No keyData provided'}, status=status.HTTP_400_BAD_REQUEST)

        profile, _ = UserProfile.objects.get_or_create(user=request.user)
        profile.encrypted_key_backup = encrypted_key_data
        profile.save()

        return Response({'status': 'success', 'message': 'Key backup stored successfully.'}, status=status.HTTP_200_OK)
    except Exception as e:
        return Response({'error': f'An unexpected error occurred: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_key_backup(request):
    """Retrieves the user's encrypted private key backup."""
    try:
        profile = UserProfile.objects.get(user=request.user)
        if profile.encrypted_key_backup:
            return Response({'keyData': profile.encrypted_key_backup}, status=status.HTTP_200_OK)
        else:
            return Response({'error': 'No key backup found for this user.'}, status=status.HTTP_404_NOT_FOUND)
    except UserProfile.DoesNotExist:
        return Response({'error': 'User profile not found.'}, status=status.HTTP_404_NOT_FOUND)
    except Exception as e:
        return Response({'error': f'An unexpected error occurred: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

# --- Your other crypto views (get_public_key, get_room_public_keys) remain the same ---
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_public_key(request, user_id):
    """Get public key for a specific user."""
    try:
        user = User.objects.get(id=user_id)
        crypto_profile = UserCrypto.objects.filter(user=user, is_active=True).first()
        if not crypto_profile:
            return Response({'error': 'User has no active public key'}, status=status.HTTP_404_NOT_FOUND)
        return Response({
            'publicKey': crypto_profile.get_public_key_json(),
            'fingerprint': crypto_profile.key_fingerprint,
            'version': crypto_profile.key_version,
            'username': user.username
        })
    except User.DoesNotExist:
        return Response({'error': 'User not found'}, status=status.HTTP_404_NOT_FOUND)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_room_public_keys(request, room_id):
    """Get public keys for all members of a chat room."""
    try:
        room = ChatRoom.objects.get(id=room_id)
        if not room.members.filter(id=request.user.id).exists():
            return Response({'error': 'You are not a member of this room'}, status=status.HTTP_403_FORBIDDEN)
        
        members_keys = []
        for member in room.members.all():
            crypto_profile = UserCrypto.objects.filter(user=member, is_active=True).first()
            if crypto_profile:
                members_keys.append({
                    'userId': member.id,
                    'username': member.username,
                    'publicKey': crypto_profile.get_public_key_json(),
                    'fingerprint': crypto_profile.key_fingerprint,
                })
        return Response({'roomId': room_id, 'members': members_keys})
    except ChatRoom.DoesNotExist:
        return Response({'error': 'Chat room not found'}, status=status.HTTP_404_NOT_FOUND)