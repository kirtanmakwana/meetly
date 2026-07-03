from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.models import User
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.contrib.auth.password_validation import validate_password
from django.http import JsonResponse, HttpResponseForbidden
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.utils import timezone
from chat.models import UserProfile
from django.db.models import Q, Max, Count
import json
import base64
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from .models import UserProfile, ChatRoom, Message, FavoriteChat, IndividualChatClear, Feedback, Note, ArchivedChat
from channels.layers import get_channel_layer
from asgiref.sync import async_to_sync
from ldap3 import Server, Connection, ALL, SIMPLE, SUBTREE
import requests
from urllib.parse import urlencode
import urllib3
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry

from django.contrib.auth import get_user_model
from django.views.decorators.cache import never_cache

# Simple encryption utilities
def get_encryption_key():
    """Get or create a simple encryption key for the chat app"""
    # Generate a proper 32-byte key for Fernet
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    import os
    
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
    """Simple message encryption"""
    try:
        key = get_encryption_key()
        fernet = Fernet(key)
        encrypted = fernet.encrypt(message.encode())
        return base64.urlsafe_b64encode(encrypted).decode()
    except Exception as e:
        print(f"Encryption error: {e}")
        return message  # Fallback to plain text

def decrypt_message(encrypted_message):
    """Simple message decryption"""
    try:
        key = get_encryption_key()
        fernet = Fernet(key)
        encrypted_bytes = base64.urlsafe_b64decode(encrypted_message.encode())
        decrypted = fernet.decrypt(encrypted_bytes)
        return decrypted.decode()
    except Exception as e:
        print(f"Decryption error: {e}")
        return encrypted_message  # Fallback to encrypted text


# def authenticate_ldap(username, password):
#     """
#     Authenticate user against LDAP server
#     Returns user info dict if successful, None if failed
#     """
#     ldap_server = '192.168.150.109'
#     ldap_port = 389
#     base_dn = 'dc=bisag,dc=local'
    
#     # DN formats to try for authentication
#     dns_to_try = [
#         f'cn={username},cn=Users,dc=bisag,dc=local',
#         f'cn={username},ou=Users,dc=bisag,dc=local',
#         f'{username}@bisag.local',
#         f'uid={username},cn=Users,dc=bisag,dc=local',
#         f'sAMAccountName={username},cn=Users,dc=bisag,dc=local'
#     ]
    
#     try:
#         server = Server(ldap_server, port=ldap_port, get_info=ALL)
        
#         for dn in dns_to_try:
#             try:
#                 conn = Connection(server, user=dn, password=password, authentication=SIMPLE)
#                 if conn.bind():
#                     # Authentication successful, now get user info
#                     user_info = {
#                         'username': username,
#                         'dn': dn,
#                         'email': '',
#                         'first_name': '',
#                         'last_name': ''
#                     }
                    
#                     # Try to get additional user information
#                     search_success = conn.search(
#                         dn, 
#                         '(objectClass=*)', 
#                         SUBTREE, 
#                         attributes=['cn', 'mail', 'givenName', 'sn', 'sAMAccountName', 'displayName']
#                     )
                    
#                     if search_success and conn.entries:
#                         entry = conn.entries[0]
#                         user_info['email'] = str(getattr(entry, 'mail', '')) if hasattr(entry, 'mail') else ''
#                         user_info['first_name'] = str(getattr(entry, 'givenName', '')) if hasattr(entry, 'givenName') else ''
#                         user_info['last_name'] = str(getattr(entry, 'sn', '')) if hasattr(entry, 'sn') else ''
                        
#                         # If first/last name not available, try to parse displayName or cn
#                         if not user_info['first_name'] and not user_info['last_name']:
#                             display_name = str(getattr(entry, 'displayName', '')) if hasattr(entry, 'displayName') else ''
#                             if not display_name:
#                                 display_name = str(getattr(entry, 'cn', '')) if hasattr(entry, 'cn') else ''
                            
#                             if display_name:
#                                 name_parts = display_name.split(' ', 1)
#                                 user_info['first_name'] = name_parts[0] if len(name_parts) > 0 else ''
#                                 user_info['last_name'] = name_parts[1] if len(name_parts) > 1 else ''
                    
#                     conn.unbind()
#                     return user_info
#                 else:
#                     print(f"LDAP Auth failed for DN: {dn}")
#             except Exception as e:
#                 print(f"LDAP Error for DN {dn}: {e}")
#                 continue
        
#         return None
#     except Exception as e:
#         print(f"LDAP Connection Error: {e}")
#         return None


def authenticate_owa(username, password):
    """
    Authenticate user against OWA (Outlook Web Access)
    Returns session cookies if successful, None if failed
    """
    owa_url = 'https://192.168.150.109/owa/auth/logon.aspx'
    owa_base_url = 'https://192.168.150.109'
    
    # Disable SSL warnings for self-signed certificates
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    session = requests.Session()
    session.verify = False  # Disable SSL verification for internal servers
    
    # Set up retry strategy
    retry_strategy = Retry(
        total=3,
        status_forcelist=[429, 500, 502, 503, 504],
        method_whitelist=["HEAD", "GET", "OPTIONS", "POST"]
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    
    try:
        # First, get the login page to extract any necessary tokens/viewstate
        print(f"Getting OWA login page...")
        login_page = session.get(owa_url, timeout=10)
        
        if login_page.status_code != 200:
            print(f"Failed to get OWA login page: {login_page.status_code}")
            return None
        
        # Prepare login data
        login_data = {
            'username': username,
            'password': password,
            'destination': f'{owa_base_url}/owa/',
            'flags': '4',
            'forcedownlevel': '0',
            'trusted': '0'
        }
        
        # Try different username formats for OWA
        username_formats = [
            username,  # plain username
            f'{username}@bisag.local',  # with domain
            f'bisag\\{username}',  # with domain prefix
            f'bisag.local\\{username}'  # with full domain
        ]
        
        for user_format in username_formats:
            print(f"Trying OWA login with username format: {user_format}")
            login_data['username'] = user_format
            
            # Attempt login
            response = session.post(
                owa_url,
                data=login_data,
                timeout=10,
                allow_redirects=False
            )
            
            # Check for successful authentication
            if response.status_code in [302, 301]:  # Redirect indicates success
                redirect_location = response.headers.get('Location', '')
                if '/owa/' in redirect_location.lower() and 'auth' not in redirect_location.lower():
                    print(f"✓ OWA authentication successful for {user_format}")
                    return {
                        'session_cookies': session.cookies,
                        'username_format': user_format,
                        'session': session
                    }
            elif response.status_code == 200:
                # Check response content for success indicators
                response_text = response.text.lower()
                if 'inbox' in response_text or 'outlook' in response_text:
                    print(f"✓ OWA authentication successful for {user_format}")
                    return {
                        'session_cookies': session.cookies,
                        'username_format': user_format,
                        'session': session
                    }
            
            print(f"✗ OWA authentication failed for {user_format}: {response.status_code}")
        
        return None
        
    except requests.exceptions.RequestException as e:
        print(f"OWA Connection Error: {e}")
        return None
    except Exception as e:
        print(f"OWA Authentication Error: {e}")
        return None


def store_owa_session(user, owa_auth_result):
    """
    Store OWA session information in user session
    """
    if owa_auth_result and 'session_cookies' in owa_auth_result:
        # Store essential cookie information in Django session
        # Note: We're not storing the actual session object, just the cookie data
        cookie_data = {}
        for cookie in owa_auth_result['session_cookies']:
            cookie_data[cookie.name] = {
                'value': cookie.value,
                'domain': cookie.domain,
                'path': cookie.path
            }
        
        # You might want to encrypt this data for security
        return {
            'owa_cookies': cookie_data,
            'owa_username_format': owa_auth_result.get('username_format'),
            'owa_authenticated': True
        }
    return None


# from keycloak import KeycloakOpenID


# keycloak_openid = KeycloakOpenID(
#     server_url='https://192.168.7.45:6443',
#     realm_name='master',
#     client_id='django-test',login_view
#     client_secret_key='uyN1UuJ4MUxswRYk2SjnTsZRoeaspWts',
#     verify=False,

# )

# def login_view(request):
#     if request.method == 'POST':
#         username = request.POST['username']
#         password = request.POST['password']

#         try:
#             # Try to get token using Keycloak (validates credentials)
#             token = keycloak_openid.token(username, password)

#             # Optionally get user info from Keycloak
#             userinfo = keycloak_openid.userinfo(token['access_token'])
#             print(userinfo,'------------------------------------------')
#             # Get or create a local Django user
#             user, created = User.objects.get_or_create(username=username)
#             user.email = userinfo.get('email', '')
#             user.first_name = userinfo.get('given_name', '')
#             user.last_name = userinfo.get('family_name', '')
#             # print(user.first_name,'=-=-=-=-=-=-')
#             # print(token['access_token'],'=-----------------')
#             user.save()

#             # Log the user into Django session
#             login(request, user)
#             return redirect('/dashboard/')

#         except Exception as e:
#             print("Keycloak login failed:", e)
#             messages.error(request, 'Invalid username or password')
#     return render(request, 'chat/login.html')


# def login_view(request):
#     if request.user.is_authenticated:
#         return redirect('/dashboard/')
    
#     if request.method == 'POST':
#         username = request.POST['username']
#         password = request.POST['password']
        
#         # First try LDAP authentication
#         ldap_user_info = authenticate_ldap(username, password)
#         if ldap_user_info:
#             # LDAP authentication successful
#             try:
#                 # Get or create Django user
#                 user, created = User.objects.get_or_create(username=username)
                
#                 # Update user information from LDAP
#                 if ldap_user_info.get('email'):
#                     user.email = ldap_user_info['email']
#                 if ldap_user_info.get('first_name'):
#                     user.first_name = ldap_user_info['first_name']
#                 if ldap_user_info.get('last_name'):
#                     user.last_name = ldap_user_info['last_name']
                
#                 user.save()
                
#                 # Log the user into Django session (bypass password check)
#                 user.backend = 'django.contrib.auth.backends.ModelBackend'
#                 login(request, user)
                
#                 # Create or update user profile
#                 profile, created = UserProfile.objects.get_or_create(user=user)
#                 profile.is_online = True
#                 profile.save()
                
#                 # Attempt OWA authentication in the background
#                 print(f"Attempting OWA authentication for {username}...")
#                 owa_auth_result = authenticate_owa(username, password)
#                 if owa_auth_result:
#                     print("✓ OWA authentication successful, storing session data")
#                     owa_session_data = store_owa_session(user, owa_auth_result)
#                     if owa_session_data:
#                         # Store OWA session data in Django session
#                         request.session.update(owa_session_data)
#                         request.session['owa_login_time'] = timezone.now().isoformat()
#                         messages.success(request, 'Successfully logged into SWA and Outlook Web Access')
#                 else:
#                     print("✗ OWA authentication failed, but SWA login successful")
#                     messages.info(request, 'Logged into SWA. Outlook Web Access login failed.')
                
#                 return redirect('/dashboard/')
                
#             except Exception as e:
#                 print(f"Error creating/updating user after LDAP auth: {e}")
#                 messages.error(request, 'Authentication successful but failed to create user session')
#         else:
#             # LDAP authentication failed, try local Django authentication as fallback
#             user = authenticate(request, username=username, password=password)
#             if user:
#                 login(request, user)
#                 profile, created = UserProfile.objects.get_or_create(user=user)
#                 profile.is_online = True
#                 profile.save()
#                 return redirect('/dashboard/')
#             else:
#                 messages.error(request, 'Invalid username or password')
    
#     return render(request, 'chat/login.html')



LDAP_SERVER = 'ldap://192.168.7.45'
BASE_DN = 'dc=bisag,dc=com'

@never_cache
def login_view(request):
    if request.user.is_authenticated:
        return redirect("/dashboard/")

    if request.method == "POST":
        username = request.POST.get("username")
        password = request.POST.get("password")

        # Check if user is pending approval
        existing_user = User.objects.filter(username=username).first()
        if existing_user and not existing_user.is_active:
            # Check if there is a profile and if they are not approved
            profile = UserProfile.objects.filter(user=existing_user).first()
            if profile and not profile.is_approved:
                messages.warning(request, "Coming soon, admin will allow you.")
                return render(request, "chat/login.html")

        # 1. Try Local Django Authentication first
        user = authenticate(request, username=username, password=password)
        if user is not None:
             login(request, user)
             messages.success(request, f"Welcome back, {username}!")
             return redirect("/dashboard/")

        # 2. If Use is not found locally, Try LDAP Authentication
        #user_dn = f"cn={username},{BASE_DN}"  # Or add ou=users if needed
        user_dn = f"cn={username},cn=group,{BASE_DN}"

        try:
            server = Server(LDAP_SERVER, get_info=ALL)
            conn = Connection(server, user=user_dn, password=password, authentication=SIMPLE)

            if conn.bind():
                # ✅ Successful LDAP bind
                # Get or create a Django user
                user, created = User.objects.get_or_create(username=username)

                # Optionally, set fields (e.g. email) from LDAP later here

                # ✅ Log the user into Django
                login(request, user)

                messages.success(request, f"Welcome, {username}!")
                conn.unbind()
                return redirect("/dashboard/")  # Your desired URL
            else:
                messages.error(request, "Invalid credentials")

        except Exception as e:
            messages.error(request, f"Login failed: {str(e)}")

    return render(request, "chat/login.html")

def register_view(request):
    if request.user.is_authenticated:
        return redirect('chat_home')
    
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        password_confirm = request.POST.get('password_confirm')
        
        # New fields
        first_name = request.POST.get('first_name', '')
        last_name = request.POST.get('last_name', '')
        email = request.POST.get('email', '')
        room_number = request.POST.get('room_number', '')
        department = request.POST.get('department', '')
        emp_id = request.POST.get('emp_id', '')
        mobile_number = request.POST.get('mobile_number', '')
        avatar = request.FILES.get('avatar')
        
        # Get IP address
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip_address = x_forwarded_for.split(',')[0]
        else:
            ip_address = request.META.get('REMOTE_ADDR')
        
        if password != password_confirm:
            messages.error(request, 'Passwords do not match')
            return render(request, 'chat/register.html')
        
        if User.objects.filter(username=username).exists():
            messages.error(request, 'Username already exists')
            return render(request, 'chat/register.html')
        
        try:
            validate_password(password)
            # Create user but make them inactive until admin approves
            user = User.objects.create_user(
                username=username, 
                password=password,
                email=email,
                first_name=first_name,
                last_name=last_name,
                is_active=False  # Must be approved by admin
            )
            
            # Create profile with additional details
            UserProfile.objects.create(
                user=user,
                room_number=room_number,
                department=department,
                emp_id=emp_id,
                ip_address=ip_address,
                mobile_number=mobile_number,
                avatar=avatar,
                is_approved=False
            )
            
            messages.success(request, 'Account created successfully! It is pending admin approval.')
            return redirect('/login/') # Redirect to login page
        except ValidationError as e:
            for error in e.messages:
                messages.error(request, error)
    
    return render(request, 'chat/register.html')

@login_required
def chat_home(request):
    # Create or update user profile
    profile, created = UserProfile.objects.get_or_create(user=request.user)
    profile.is_online = True
    profile.last_seen = timezone.now()
    profile.save()
    
    return render(request, 'chat/home.html')


@login_required
def outlook_view(request):
    """
    Handle Outlook Web Access view with automatic SSO
    """
    # Check if user has OWA session data
    if request.session.get('owa_authenticated'):
        # User has valid OWA session, redirect to OWA with session restoration
        owa_url = 'https://192.168.150.109/owa/'
        
        # Create a custom response that will open OWA in an iframe or new window
        context = {
            'owa_url': owa_url,
            'owa_authenticated': True,
            'owa_username_format': request.session.get('owa_username_format'),
            'login_time': request.session.get('owa_login_time')
        }
        return render(request, 'dashboard/outlook.html', context)
    else:
        # No OWA session, inform user about manual login
        context = {
            'owa_url': 'https://192.168.150.109/owa/auth/logon.aspx?url=https%3a%2f%2f192.168.150.109%2fowa%2f&reason=0',
            'owa_authenticated': False,
            'message': 'Please log in manually to Outlook Web Access'
        }
        return render(request, 'dashboard/outlook.html', context)



@login_required
def logout_view(request):
    """
    Handles user logout, ensuring their online status is correctly updated.
    """
    if request.user.is_authenticated:
        try:
            # Get the user's profile and set their status to offline.
            profile = UserProfile.objects.get(user=request.user)
            profile.is_online = False
            profile.last_seen = timezone.now()
            profile.save()
            print(f"User '{request.user.username}' logged out. Status set to offline in database.")

        except UserProfile.DoesNotExist:
            # Handle case where profile might not exist for some reason
            print(f"Warning: UserProfile not found for user '{request.user.username}' during logout.")
            pass
    
    # Perform the standard Django logout
    logout(request)
    
    # Redirect to the login page
    return redirect('login') # Make sure 'login' is the correct name of your login URL

# API Views
@login_required
def api_user_me(request):
    profile, created = UserProfile.objects.get_or_create(user=request.user)
    return JsonResponse({
        'user': {
            'id': request.user.id,
            'username': request.user.username,
            'avatar': profile.avatar.url if profile.avatar else None,
            'is_online': profile.is_online
        }
    })

@login_required
def api_chats(request):
    chat_type = request.GET.get('type', 'chats')
    
    if chat_type == 'users':
        # Get all users except current user, ordered alphabetically
        users = User.objects.exclude(id=request.user.id).order_by('username')
        
        users_data = []
        for user in users:
            # Get or create user profile
            profile, created = UserProfile.objects.get_or_create(user=user)
            
            # Get last message between current user and this user
            last_message = Message.objects.filter(
                Q(user=request.user, room__members=user) | 
                Q(user=user, room__members=request.user)
            ).order_by('-timestamp').first()
            
            # Decrypt last message if encrypted
            last_message_content = None
            if last_message:
                if last_message.is_encrypted and last_message.encrypted_content:
                    if last_message.encryption_version == 2:
                        # Hybrid encryption - use plain text content
                        last_message_content = last_message.content
                    else:
                        # Legacy encryption - decrypt
                        last_message_content = decrypt_message(last_message.encrypted_content)
                else:
                    last_message_content = last_message.content
            
            users_data.append({
                'id': user.id,
                'name': user.username,
                'avatar': profile.avatar.url if profile.avatar else None,
                'is_online': profile.is_online,
                'last_message': last_message_content,
                'last_message_time': last_message.timestamp.isoformat() if last_message else None,
                'user_id': user.id
            })
        
        return JsonResponse({'chats': users_data})
    
    elif chat_type == 'groups':
        # Get group chats where user is a member
        groups = ChatRoom.objects.filter(members=request.user, is_group=True).order_by('name')
        groups_data = []
        for group in groups:
            last_message = group.messages.last()
            # Check if this group is favorited
            is_favorited = FavoriteChat.objects.filter(user=request.user, chat_room=group).exists()
            
            # Decrypt last message if encrypted
            last_message_content = None
            if last_message:
                if last_message.is_encrypted and last_message.encrypted_content:
                    if last_message.encryption_version == 2:
                        # Hybrid encryption - use plain text content
                        last_message_content = last_message.content
                    else:
                        # Legacy encryption - decrypt
                        last_message_content = decrypt_message(last_message.encrypted_content)
                else:
                    last_message_content = last_message.content
            
            # Count unread messages in group (messages from other users that current user hasn't read)
            unread_count = group.messages.filter(
                is_read=False
            ).exclude(user=request.user).count()
            groups_data.append({
                'id': group.id,
                'name': group.name,
                'avatar': None,
                'is_online': True,
                'last_message': last_message_content,
                'last_message_time': last_message.timestamp.isoformat() if last_message else None,
                'member_count': group.members.count(),
                'is_admin': group.created_by == request.user,  # Check if user is group owner
                'chat_type': 'groups',
                'description': group.description,
                'members': list(group.members.values_list('id', flat=True)),
                'is_favorited': is_favorited,
                'is_archived': ArchivedChat.objects.filter(user=request.user, chat_room=group).exists(),
                'created_by': group.created_by.id if group.created_by else None,
                'unread_count': unread_count
            })
        return JsonResponse({'chats': groups_data})
    
    else:
        # Get personal chats (rooms where user has exchanged messages)
        user_rooms = ChatRoom.objects.filter(
            members=request.user,
            is_group=False,
            is_deleted=False
        ).annotate(
            message_count=Count('messages'),
            last_message_time=Max('messages__timestamp')
        ).filter(message_count__gt=0).order_by('-last_message_time')
        
        chats_data = []
        seen_users = set()
        
        for room in user_rooms:
            other_user = room.members.exclude(id=request.user.id).first()
            if other_user and other_user.id not in seen_users:
                seen_users.add(other_user.id)
                profile, created = UserProfile.objects.get_or_create(user=other_user)
                last_message = room.messages.last()
                
                # Check if this chat is favorited
                is_favorited = FavoriteChat.objects.filter(user=request.user, chat_room=room).exists()
                
                # Decrypt last message if encrypted
                last_message_content = None
                if last_message:
                    if last_message.is_encrypted and last_message.encrypted_content:
                        if last_message.encryption_version == 2:
                            # Hybrid encryption - use plain text content
                            last_message_content = last_message.content
                        else:
                            # Legacy encryption - decrypt
                            last_message_content = decrypt_message(last_message.encrypted_content)
                    else:
                        last_message_content = last_message.content
                
                # Count unread messages (messages from other user that current user hasn't read)
                unread_count = room.messages.filter(
                    user=other_user,
                    is_read=False
                ).exclude(user=request.user).count()
                chats_data.append({
                    'id': room.id,
                    'name': other_user.username,
                    'avatar': profile.avatar.url if profile.avatar else None,
                    'is_online': profile.is_online,
                    'last_message': last_message_content,
                    'last_message_time': last_message.timestamp.isoformat() if last_message else None,
                    'user_id': other_user.id,
                    'chat_type': 'personal',
                    'is_favorited': is_favorited,
                'is_archived': ArchivedChat.objects.filter(user=request.user, chat_room=room).exists(),
                    'unread_count': unread_count
                })
        
        # Sort chats: favorites first, then by last message time
        chats_data.sort(key=lambda x: (not x['is_favorited'], x['last_message_time'] or ''), reverse=True)
        
        return JsonResponse({'chats': chats_data})

@login_required  
def api_chat_messages(request, chat_id):
    if request.method == 'GET':
        try:
            # Check if it's a user ID (for new chats) or room ID
            if request.GET.get('user_id'):
                # Starting new chat with user
                other_user = User.objects.get(id=chat_id)
                # Find or create room between these users
                room = ChatRoom.objects.filter(
                    members=request.user,
                    is_group=False
                ).filter(
                    members=other_user
                ).annotate(
                    member_count=Count('members')
                ).filter(member_count=2).first()
                if not room:
                    room = ChatRoom.objects.create(
                        name=f"Chat_{min(request.user.id, other_user.id)}_{max(request.user.id, other_user.id)}",
                        is_group=False
                    )
                    room.members.add(request.user, other_user)
                # Filter messages based on IndividualChatClear
                clear_obj = IndividualChatClear.objects.filter(user=request.user, chat_room=room).first()
                if clear_obj:
                    messages_list = room.messages.filter(id__gt=clear_obj.last_message_id).order_by('timestamp')
                else:
                    messages_list = room.messages.all().order_by('timestamp')
            else:
                # Existing room
                room = ChatRoom.objects.get(id=chat_id, members=request.user)
                clear_obj = IndividualChatClear.objects.filter(user=request.user, chat_room=room).first()
                if clear_obj:
                    messages_list = room.messages.filter(id__gt=clear_obj.last_message_id).order_by('timestamp')
                else:
                    messages_list = room.messages.all().order_by('timestamp')
            messages_data = []
            for message in messages_list:
                # Decrypt message content if encrypted
                if message.is_encrypted and message.encrypted_content:
                    if message.encryption_version == 2:
                        # Hybrid encryption - return encrypted data for client-side decryption
                        try:
                            import json
                            encrypted_data = json.loads(message.encrypted_content)
                            
                            # Check if this is a file encryption (contains file metadata)
                            encrypted_file_data = None
                            if ('originalFileName' in encrypted_data or 
                                'isEncryptedFile' in encrypted_data or
                                message.sender_key_fingerprint == 'hybrid-file-encryption'):
                                encrypted_file_data = encrypted_data
                            
                            messages_data.append({
                                'id': message.id,
                                'content': '[Encrypted Message]',  # Placeholder
                                'encrypted_message': encrypted_data.get('encrypted_message'),
                                'encryption_iv': encrypted_data.get('encryption_iv'),
                                'encrypted_session_keys': encrypted_data.get('encrypted_session_keys'),
                                'encryption_algorithm': encrypted_data.get('encryption_algorithm'),
                                'is_encrypted': True,
                                'file': message.file.url if message.file else None,
                                'encrypted_file_data': encrypted_file_data,
                                'user_id': message.user.id if message.user else None,
                                'username': message.user.username if message.user else 'System',
                                'timestamp': message.timestamp.isoformat(),
                                'is_deleted': message.is_deleted,
                                'deleted_by_username': message.deleted_by.username if message.deleted_by else None,
                                'is_highlighted': message.is_highlighted,
                                'highlighted_by_username': message.highlighted_by.username if message.highlighted_by else None,
                                'is_system_message': message.is_system_message,
                                # ADD THESE LINES
                                'is_delivered': message.is_delivered,
                                'delivered_at': message.delivered_at.isoformat() if message.delivered_at else None,
                                'is_read': message.is_read,
                                'read_at': message.read_at.isoformat() if message.read_at else None
                            })
                            continue
                        except (json.JSONDecodeError, KeyError):
                            # Fallback to plain text if JSON parsing fails
                            decrypted_content = message.content
                    else:
                        # Legacy simple encryption
                        decrypted_content = decrypt_message(message.encrypted_content)
                else:
                    decrypted_content = message.content
                    
                messages_data.append({
                    'id': message.id,
                    'content': decrypted_content,
                    'file': message.file.url if message.file else None,
                    'user_id': message.user.id if message.user else None,
                    'username': message.user.username if message.user else 'System',
                    'timestamp': message.timestamp.isoformat(),
                    'is_deleted': message.is_deleted,
                    'deleted_by_username': message.deleted_by.username if message.deleted_by else None,
                    'is_highlighted': message.is_highlighted,
                    'highlighted_by_username': message.highlighted_by.username if message.highlighted_by else None,
                    'is_system_message': message.is_system_message
                })
            
            # Mark all unread messages from other users as read
            unread_messages = room.messages.filter(
                is_read=False
            ).exclude(user=request.user)

            # Get the IDs before updating
            unread_message_ids = list(unread_messages.values_list('id', flat=True))

            # Update the messages
            unread_messages.update(
                is_read=True,
                read_at=timezone.now()
            )

            # ========== ADD WEBSOCKET BROADCAST FOR READ STATUS ==========
            if unread_message_ids:
                channel_layer = get_channel_layer()
                # chat_type_str = 'groups' if room.is_group else 'personal'
                room_group_name = f'chat_room_{room.id}'
                
                async_to_sync(channel_layer.group_send)(
                    room_group_name,
                    {
                        'type': 'read_status',
                        'message_ids': unread_message_ids,
                        'user_id': request.user.id,
                        'status': 'read'
                    }
                )
                print(f'[API] Broadcasted read status for {len(unread_message_ids)} messages')
            # ========== END BROADCAST ==========

            return JsonResponse({
                'messages': messages_data,
                'room_id': room.id
            })
        except (ChatRoom.DoesNotExist, User.DoesNotExist):
            return JsonResponse({'error': 'Chat not found'}, status=404)
    
    elif request.method == 'POST':
        try:
            is_multipart = request.content_type.startswith('multipart/form-data')
            if is_multipart:
                content = request.POST.get('content', '').strip()
                file = request.FILES.get('file')
                user_id = request.POST.get('user_id')
            else:
                data = json.loads(request.body)
                content = data.get('content', '').strip()
                file = None
                user_id = data.get('user_id')
            if not content and not file:
                return JsonResponse({'error': 'Message content or file required'}, status=400)
            # Get or create room
            if user_id:
                other_user = User.objects.get(id=user_id)
                room = ChatRoom.objects.filter(
                    members=request.user,
                    is_group=False
                ).filter(
                    members=other_user
                ).annotate(
                    member_count=Count('members')
                ).filter(member_count=2).first()
                if not room:
                    room = ChatRoom.objects.create(
                        name=f"Chat_{min(request.user.id, other_user.id)}_{max(request.user.id, other_user.id)}",
                        is_group=False
                    )
                    room.members.add(request.user, other_user)
            else:
                room = ChatRoom.objects.get(id=chat_id, members=request.user)
            if is_multipart:
                # Check if encrypted file data is provided
                encrypted_file_data = request.POST.get('encrypted_file_data')
                
                if encrypted_file_data:
                    # Handle encrypted file upload
                    try:
                        import json
                        enc_data = json.loads(encrypted_file_data)
                        
                        # Create message with encrypted file metadata
                        message = Message.objects.create(
                            room=room,
                            user=request.user,
                            content=content,
                            file=file,
                            is_encrypted=True,
                            encryption_version=2,
                            encrypted_content=encrypted_file_data,  # Store encryption metadata
                            encryption_iv=enc_data.get('iv', ''),
                            sender_key_fingerprint='hybrid-file-encryption'
                        )
                    except (json.JSONDecodeError, KeyError) as e:
                        return JsonResponse({'error': f'Invalid encrypted file data: {str(e)}'}, status=400)
                else:
                    # Regular file upload
                    message = Message.objects.create(
                        room=room,
                        user=request.user,
                        content=content,
                        file=file
                    )
            else:
                message = Message.objects.create(
                    room=room,
                    user=request.user,
                    content=content
                )

            # --- WebSocket broadcast for real-time update ---
            channel_layer = get_channel_layer()
            chat_type = 'groups' if room.is_group else 'personal'
            group_name = f"chat_room_{room.id}"
            
            # 1. Broadcast to the chat room (for active chat windows)
            async_to_sync(channel_layer.group_send)(
                group_name,
                {
                    'type': 'chat_message',
                    'message': {
                        'id': message.id,
                        'content': message.content,
                        'file': message.file.url if message.file else None,
                        'user_id': message.user.id,
                        'username': message.user.username,
                        'timestamp': message.timestamp.isoformat(),
                    },
                    'room_id': room.id,
                    'chat_type': chat_type,
                    'user_id': message.user.id,
                    'username': message.user.username,
                }
            )
            
            # 2. Broadcast to individual notification channels (for sidebar/unread counts)
            notification_payload = {
                'room_id': room.id,
                'chat_type': chat_type,
                'sender_username': request.user.username,
                'timestamp': message.timestamp.isoformat(),
                'message_id': message.id,
                'message_content': message.content if message.content else ('Attachment' if message.file else 'New message'),
                'file': message.file.url if message.file else None
            }
            
            for participant in room.members.exclude(id=request.user.id):
                member_notification_group = f'notifications_user_{participant.id}'
                async_to_sync(channel_layer.group_send)(
                    member_notification_group,
                    {
                        'type': 'new_message_notification',
                        'data': notification_payload
                    }
                )
            
            # --- End WebSocket broadcast ---
            return JsonResponse({
                'success': True,
                'message': {
                    'id': message.id,
                    'content': message.content,
                    'file': message.file.url if message.file else None,
                    'user_id': message.user.id,
                    'username': message.user.username,
                    'timestamp': message.timestamp.isoformat(),
                    'encrypted_file_data': request.POST.get('encrypted_file_data') if is_multipart else None
                },
                'room_id': room.id
            })
        except (ChatRoom.DoesNotExist, User.DoesNotExist):
            return JsonResponse({'error': 'Chat not found'}, status=404)
        except json.JSONDecodeError:
            return JsonResponse({'error': 'Invalid JSON'}, status=400)

@login_required
def api_users_online(request):
    if request.method == 'GET':
        online_users = UserProfile.objects.filter(is_online=True).values_list('user_id', flat=True)
        return JsonResponse({'users': list(online_users)})
    
    elif request.method == 'POST':
        # Update user online status
        profile, created = UserProfile.objects.get_or_create(user=request.user)
        profile.is_online = True
        profile.last_seen = timezone.now()
        profile.save()
        return JsonResponse({'success': True})

@login_required
def api_create_group(request):
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            name = data.get('name', '').strip()
            description = data.get('description', '').strip()
            member_ids = data.get('members', [])
            if not name:
                return JsonResponse({'error': 'Group name is required'}, status=400)
            if not member_ids:
                return JsonResponse({'error': 'At least one member is required'}, status=400)
            group = ChatRoom.objects.create(
                name=name,
                description=description,
                is_group=True,
                created_by=request.user  # Set the creator
            )
            group.members.add(request.user)
            added_members = []
            for member_id in member_ids:
                try:
                    user = User.objects.get(id=member_id)
                    group.members.add(user)
                    added_members.append(user.username)
                except User.DoesNotExist:
                    continue
            
            # Create system message for group creation
            if added_members:
                system_message_content = f"Group created by {request.user.username}. Members: {', '.join(added_members)}"
            else:
                system_message_content = f"Group created by {request.user.username}"
            
            Message.objects.create(
                room=group,
                user=None,  # System message has no user
                content=system_message_content,
                is_system_message=True
            )
            
            return JsonResponse({'success': True, 'group_id': group.id})
        except json.JSONDecodeError:
            return JsonResponse({'error': 'Invalid JSON'}, status=400)
    return JsonResponse({'error': 'Method not allowed'}, status=405)

@login_required
def api_modify_group(request, group_id):
    try:
        group = ChatRoom.objects.get(id=group_id, is_group=True, members=request.user)
    except ChatRoom.DoesNotExist:
        return JsonResponse({'error': 'Group not found'}, status=404)
    
    # Only group owner can modify
    if group.created_by != request.user:
        return HttpResponseForbidden('Only group owner can modify the group')
    
    if request.method == 'POST':
        data = json.loads(request.body)
        name = data.get('name', '').strip()
        description = data.get('description', '').strip()
        member_ids = data.get('members', [])
        if name:
            group.name = name
        if description is not None:
            group.description = description
        if member_ids:
            # Ensure the owner is always included
            if request.user.id not in member_ids:
                member_ids.append(request.user.id)
            group.members.set(User.objects.filter(id__in=member_ids))
        group.save()
        return JsonResponse({'success': True})
    return JsonResponse({'error': 'Method not allowed'}, status=405)

@login_required
def api_delete_group(request, group_id):
    try:
        group = ChatRoom.objects.get(id=group_id, is_group=True, members=request.user)
    except ChatRoom.DoesNotExist:
        return JsonResponse({'error': 'Group not found'}, status=404)
    # Only group owner can delete
    if group.created_by != request.user:
        return HttpResponseForbidden('Only group owner can delete the group')
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            # group_name = data.get('group_name', '').strip()
            # if group_name != group.name:
            #     return JsonResponse({'error': 'Group name does not match.'}, status=400)
        except Exception:
            pass  # No need to check group name
        group.delete()
        return JsonResponse({'success': True})
    return JsonResponse({'error': 'Method not allowed'}, status=405)

@login_required
def api_leave_group(request, group_id):
    try:
        group = ChatRoom.objects.get(id=group_id, is_group=True, members=request.user)
    except ChatRoom.DoesNotExist:
        return JsonResponse({'error': 'Group not found'}, status=404)
    
    # Group owner cannot leave (must delete or transfer ownership)
    if group.created_by == request.user:
        return JsonResponse({'error': 'Group owner cannot leave. Delete the group or transfer ownership first.'}, status=400)
    
    if request.method == 'POST':
        group.members.remove(request.user)
        
        # Create system message for member leaving
        system_message_content = f"{request.user.username} left the group"
        system_message = Message.objects.create(
            room=group,
            user=None,  # System message has no user
            content=system_message_content,
            is_system_message=True
        )
        
        # Send system message via WebSocket to all remaining group members
        channel_layer = get_channel_layer()
        room_group_name = f'chat_room_{group.id}'
        async_to_sync(channel_layer.group_send)(
            room_group_name,
            {
                'type': 'chat_message',
                'message': {
                    'id': system_message.id,
                    'content': system_message.content,
                    'user_id': None,
                    'username': 'System',
                    'timestamp': system_message.timestamp.isoformat(),
                    'is_system_message': True
                }
            }
        )
        
        return JsonResponse({'success': True, 'message': 'Left the group successfully'})
    return JsonResponse({'error': 'Method not allowed'}, status=405)

@login_required
def api_add_group_members(request, group_id):
    try:
        group = ChatRoom.objects.get(id=group_id, is_group=True, members=request.user)
    except ChatRoom.DoesNotExist:
        return JsonResponse({'error': 'Group not found'}, status=404)
    
    # Only group owner can add members
    if group.created_by != request.user:
        return HttpResponseForbidden('Only group owner can add members')
    
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            member_ids = data.get('members', [])
            if not member_ids:
                return JsonResponse({'error': 'No members to add'}, status=400)
            
            added_members = []
            for member_id in member_ids:
                try:
                    user = User.objects.get(id=member_id)
                    if user not in group.members.all():
                        group.members.add(user)
                        added_members.append(user.username)
                except User.DoesNotExist:
                    continue
            
            # Create system message for added members
            if added_members:
                added_names = ', '.join(added_members)
                system_message_content = f"{added_names} added by {request.user.username}"
                system_message = Message.objects.create(
                    room=group,
                    user=None,  # System message has no user
                    content=system_message_content,
                    is_system_message=True
                )
                
                # Send system message via WebSocket to all group members
                channel_layer = get_channel_layer()
                room_group_name = f'chat_room_{group.id}'
                async_to_sync(channel_layer.group_send)(
                    room_group_name,
                    {
                        'type': 'chat_message',
                        'message': {
                            'id': system_message.id,
                            'content': system_message.content,
                            'user_id': None,
                            'username': 'System',
                            'timestamp': system_message.timestamp.isoformat(),
                            'is_system_message': True
                        }
                    }
                )
            
            return JsonResponse({
                'success': True, 
                'message': f'Added {len(added_members)} members to the group',
                'added_members': added_members
            })
        except json.JSONDecodeError:
            return JsonResponse({'error': 'Invalid JSON'}, status=400)
    return JsonResponse({'error': 'Method not allowed'}, status=405)

@login_required
def api_group_messages(request, group_id):
    try:
        group = ChatRoom.objects.get(id=group_id, members=request.user, is_group=True)
        
        if request.method == 'GET':
            clear_obj = IndividualChatClear.objects.filter(user=request.user, chat_room=group).first()
            if clear_obj:
                messages = group.messages.filter(id__gt=clear_obj.last_message_id).order_by('timestamp')
            else:
                messages = group.messages.all().order_by('timestamp')
            messages_data = []
            for message in messages:
                # Decrypt message content if encrypted (same logic as personal chats)
                if message.is_encrypted and message.encrypted_content:
                    if message.encryption_version == 2:
                        # Hybrid encryption - return encrypted data for client-side decryption
                        try:
                            import json
                            encrypted_data = json.loads(message.encrypted_content)
                            
                            # Check if this is a file encryption (contains file metadata)
                            encrypted_file_data = None
                            if ('originalFileName' in encrypted_data or 
                                'isEncryptedFile' in encrypted_data or
                                message.sender_key_fingerprint == 'hybrid-file-encryption'):
                                encrypted_file_data = encrypted_data
                            
                            messages_data.append({
                                'id': message.id,
                                'content': '[Encrypted Message]',  # Placeholder
                                'encrypted_message': encrypted_data.get('encrypted_message'),
                                'encryption_iv': encrypted_data.get('encryption_iv'),
                                'encrypted_session_keys': encrypted_data.get('encrypted_session_keys'),
                                'encryption_algorithm': encrypted_data.get('encryption_algorithm'),
                                'is_encrypted': True,
                                'file': message.file.url if message.file else None,
                                'encrypted_file_data': encrypted_file_data,
                                'user_id': message.user.id if message.user else None,
                                'username': message.user.username if message.user else 'System',
                                'timestamp': message.timestamp.isoformat(),
                                'is_deleted': message.is_deleted,
                                'deleted_by_username': message.deleted_by.username if message.deleted_by else None,
                                'is_highlighted': message.is_highlighted,
                                'highlighted_by_username': message.highlighted_by.username if message.highlighted_by else None,
                                'is_system_message': message.is_system_message
                            })
                            continue
                        except (json.JSONDecodeError, KeyError):
                            # Fallback to plain text if JSON parsing fails
                            decrypted_content = message.content
                    else:
                        # Legacy simple encryption
                        decrypted_content = decrypt_message(message.encrypted_content)
                else:
                    decrypted_content = message.content
                    
                messages_data.append({
                    'id': message.id,
                    'content': decrypted_content,
                    'file': message.file.url if message.file else None,
                    'user_id': message.user.id if message.user else None,
                    'username': message.user.username if message.user else 'System',
                    'timestamp': message.timestamp.isoformat(),
                    'is_deleted': message.is_deleted,
                    'deleted_by_username': message.deleted_by.username if message.deleted_by else None,
                    'is_highlighted': message.is_highlighted,
                    'highlighted_by_username': message.highlighted_by.username if message.highlighted_by else None,
                    'is_system_message': message.is_system_message
                })
            # Mark all unread messages from other users as read
            unread_messages = group.messages.filter(
                is_read=False
            ).exclude(user=request.user)

            # Get the IDs before updating
            unread_message_ids = list(unread_messages.values_list('id', flat=True))

            # Update the messages
            unread_messages.update(
                is_read=True,
                read_at=timezone.now()
            )

            # ========== ADD WEBSOCKET BROADCAST FOR READ STATUS ==========
            if unread_message_ids:
                channel_layer = get_channel_layer()
                room_group_name = f'chat_room_{group.id}'
                
                async_to_sync(channel_layer.group_send)(
                    room_group_name,
                    {
                        'type': 'read_status',
                        'message_ids': unread_message_ids,
                        'user_id': request.user.id,
                        'status': 'read'
                    }
                )
                print(f'[API] Broadcasted read status for {len(unread_message_ids)} messages in group')
            # ========== END BROADCAST ==========

            return JsonResponse({
                'messages': messages_data,
                'room_id': group.id
            })
        
        elif request.method == 'POST':
            if request.content_type.startswith('multipart/form-data'):
                content = request.POST.get('content', '').strip()
                file = request.FILES.get('file')
                encrypted_file_data = request.POST.get('encrypted_file_data')
            else:
                data = json.loads(request.body)
                content = data.get('content', '').strip()
                file = None
                encrypted_file_data = None
                
            if not content and not file:
                return JsonResponse({'error': 'Message content or file required'}, status=400)
            
            # Handle encrypted file upload for groups
            if encrypted_file_data:
                try:
                    import json
                    enc_data = json.loads(encrypted_file_data)
                    
                    message = Message.objects.create(
                        room=group,
                        user=request.user,
                        content=content,
                        file=file,
                        is_encrypted=True,
                        encryption_version=2,
                        encrypted_content=encrypted_file_data,  # Store encryption metadata
                        encryption_iv=enc_data.get('iv', ''),
                        sender_key_fingerprint='hybrid-file-encryption'
                    )
                except (json.JSONDecodeError, KeyError) as e:
                    return JsonResponse({'error': f'Invalid encrypted file data: {str(e)}'}, status=400)
            else:
                # Regular message/file
                message = Message.objects.create(
                    room=group,
                    user=request.user,
                    content=content,
                    file=file
                )
            

            # --- WebSocket broadcast for real-time update ---
            channel_layer = get_channel_layer()
            group_name = f"chat_room_{group.id}"
            async_to_sync(channel_layer.group_send)(
                group_name,
                {
                    'type': 'chat_message',
                    'message': {
                        'id': message.id,
                        'content': message.content,
                        'file': message.file.url if message.file else None,
                        'user_id': message.user.id,
                        'username': message.user.username,
                        'timestamp': message.timestamp.isoformat(),
                        'encrypted_file_data': encrypted_file_data if encrypted_file_data else None
                    },
                    'room_id': group.id,
                    'user_id': message.user.id,
                    'chat_type': 'groups'
                }
            )
            
            return JsonResponse({
                'success': True,
                'message': {
                    'id': message.id,
                    'content': message.content,
                    'file': message.file.url if message.file else None,
                    'user_id': message.user.id,
                    'username': message.user.username,
                    'timestamp': message.timestamp.isoformat(),
                    'encrypted_file_data': encrypted_file_data if encrypted_file_data else None
                }
            })
            
    except ChatRoom.DoesNotExist:
        return JsonResponse({'error': 'Group not found'}, status=404)
    except json.JSONDecodeError:
        return JsonResponse({'error': 'Invalid JSON'}, status=400)

@login_required
def api_group_info(request, group_id):
    try:
        group = ChatRoom.objects.get(id=group_id, members=request.user, is_group=True)
        
        # Get group members with their profiles
        members_data = []
        for member in group.members.all():
            profile, created = UserProfile.objects.get_or_create(user=member)
            members_data.append({
                'id': member.id,
                'username': member.username,
                'avatar': profile.avatar.url if profile.avatar else None,
                'is_online': profile.is_online,
                'is_owner': group.created_by == member
            })
        
        return JsonResponse({
            'success': True,
            'group': {
                'id': group.id,
                'name': group.name,
                'description': group.description,
                'created_at': group.created_at.isoformat(),
                'created_by': {
                    'id': group.created_by.id,
                    'username': group.created_by.username
                } if group.created_by else None,
                'members': members_data,
                'member_count': len(members_data),
                'is_owner': group.created_by == request.user
            }
        })
    except ChatRoom.DoesNotExist:
        return JsonResponse({'success': False, 'message': 'Group not found'}, status=404)

@login_required
def api_user_profile(request):
    if request.method == 'POST':
        profile, _ = UserProfile.objects.get_or_create(user=request.user)
        username = request.POST.get('username', '').strip()
        avatar = request.FILES.get('avatar')
        if username:
            # Check if username is unique
            if User.objects.filter(username=username).exclude(id=request.user.id).exists():
                return JsonResponse({'success': False, 'error': 'Username already taken'})
            request.user.username = username
            request.user.save()
        if avatar:
            profile.avatar = avatar
            profile.save()
        return JsonResponse({'success': True})
    return JsonResponse({'success': False, 'error': 'Invalid request'}, status=400)

@login_required
def api_delete_chat(request, chat_id):
    if request.method == 'POST':
        try:
            room = ChatRoom.objects.get(id=chat_id, members=request.user)
            room.is_deleted = True
            room.deleted_by = request.user
            room.deleted_at = timezone.now()
            room.save()
            return JsonResponse({'success': True, 'message': 'Chat deleted successfully'})
        except ChatRoom.DoesNotExist:
            return JsonResponse({'success': False, 'message': 'Chat not found'}, status=404)
    return JsonResponse({'success': False, 'message': 'Invalid request'}, status=400)

@login_required
def api_toggle_favorite(request, chat_id):
    if request.method == 'POST':
        try:
            room = ChatRoom.objects.get(id=chat_id, members=request.user)
            favorite, created = FavoriteChat.objects.get_or_create(user=request.user, chat_room=room)
            
            if not created:
                # If it already exists, remove it (toggle off)
                favorite.delete()
                return JsonResponse({'success': True, 'is_favorited': False, 'message': 'Removed from favorites'})
            else:
                return JsonResponse({'success': True, 'is_favorited': True, 'message': 'Added to favorites'})
        except ChatRoom.DoesNotExist:
            return JsonResponse({'success': False, 'message': 'Chat not found'}, status=404)
    return JsonResponse({'success': False, 'message': 'Invalid request'}, status=400)

@login_required
def api_clear_chat(request, chat_id):
    if request.method == 'POST':
        try:
            room = ChatRoom.objects.get(id=chat_id, members=request.user)
            last_message = room.messages.last()
            last_message_id = last_message.id if last_message else 0
            clear_obj, created = IndividualChatClear.objects.get_or_create(user=request.user, chat_room=room)
            clear_obj.last_message_id = last_message_id
            clear_obj.cleared_at = timezone.now()
            clear_obj.save()
            return JsonResponse({'success': True, 'message': 'Chat cleared successfully'})
        except ChatRoom.DoesNotExist:
            return JsonResponse({'success': False, 'message': 'Chat not found'}, status=404)
    return JsonResponse({'success': False, 'message': 'Invalid request'}, status=400)

@login_required
def api_view_profile(request, user_id):
    try:
        user = User.objects.get(id=user_id)
        profile, created = UserProfile.objects.get_or_create(user=user)
        
        # Get chat statistics
        chat_rooms = ChatRoom.objects.filter(members=user, is_group=False)
        total_messages = Message.objects.filter(user=user).count()
        total_chats = chat_rooms.count()
        
        return JsonResponse({
            'success': True,
            'profile': {
                'id': user.id,
                'username': user.username,
                'avatar': profile.avatar.url if profile.avatar else None,
                'is_online': profile.is_online,
                'last_seen': profile.last_seen.isoformat() if profile.last_seen else None,
                'total_messages': total_messages,
                'total_chats': total_chats,
                'date_joined': user.date_joined.isoformat()
            }
        })
    except User.DoesNotExist:
        return JsonResponse({'success': False, 'message': 'User not found'}, status=404)

@login_required
def api_search_chat_content(request, chat_id):
    query = request.GET.get('q', '').strip()
    if not query:
        return JsonResponse({'success': False, 'message': 'Search query is required'}, status=400)
    
    try:
        room = ChatRoom.objects.get(id=chat_id, members=request.user)
        messages = room.messages.filter(
            Q(content__icontains=query) | 
            Q(user__username__icontains=query)
        ).order_by('-timestamp')[:50]
        
        results = []
        for message in messages:
            results.append({
                'id': message.id,
                'content': message.content,
                'user': message.user.username,
                'timestamp': message.timestamp.isoformat(),
                'file': message.file.url if message.file else None
            })
        
        return JsonResponse({
            'success': True,
            'results': results,
            'count': len(results)
        })
    except ChatRoom.DoesNotExist:
        return JsonResponse({'success': False, 'message': 'Chat not found'}, status=404)

@login_required
def api_search_group_content(request, group_id):
    query = request.GET.get('q', '').strip()
    if not query:
        return JsonResponse({'success': False, 'message': 'Search query is required'}, status=400)
    
    try:
        group = ChatRoom.objects.get(id=group_id, members=request.user, is_group=True)
        messages = group.messages.filter(
            Q(content__icontains=query) | 
            Q(user__username__icontains=query)
        ).order_by('-timestamp')[:50]
        
        results = []
        for message in messages:
            results.append({
                'id': message.id,
                'content': message.content,
                'user': message.user.username,
                'timestamp': message.timestamp.isoformat(),
                'file': message.file.url if message.file else None
            })
        
        return JsonResponse({
            'success': True,
            'results': results,
            'count': len(results)
        })
    except ChatRoom.DoesNotExist:
        return JsonResponse({'success': False, 'message': 'Group not found'}, status=404)

@login_required
def api_search_people(request):
    query = request.GET.get('q', '').strip()
    if not query:
        return JsonResponse({'success': False, 'message': 'Search query is required'}, status=400)
    
    users = User.objects.filter(
        Q(username__icontains=query) | 
        Q(first_name__icontains=query) | 
        Q(last_name__icontains=query)
    ).exclude(id=request.user.id)[:20]
    
    results = []
    for user in users:
        profile, created = UserProfile.objects.get_or_create(user=user)
        results.append({
            'id': user.id,
            'username': user.username,
            'avatar': profile.avatar.url if profile.avatar else None,
            'is_online': profile.is_online
        })
    
    return JsonResponse({
        'success': True,
        'results': results,
        'count': len(results)
    })

@login_required
@require_http_methods(["POST"]) # Ensures this view only accepts POST requests
def api_highlight_message(request, message_id):
    """
    Toggles the highlight status of a message, saves it, 
    and broadcasts the change to all clients in the room via WebSocket.
    """
    try:
        message = Message.objects.get(id=message_id)

        # Authorization: Check if the user is a member of the chat room
        if not message.room.members.filter(id=request.user.id).exists():
            return JsonResponse({'success': False, 'error': 'Access denied'}, status=403)

        # --- Main Toggle Logic ---
        if message.is_highlighted:
            # If it's already highlighted, remove the highlight
            message.is_highlighted = False
            message.highlighted_by = None
            message.highlighted_at = None
            new_highlight_state = False
            success_message = 'Highlight removed successfully'
        else:
            # If it's not highlighted, add the highlight
            message.is_highlighted = True
            message.highlighted_by = request.user
            message.highlighted_at = timezone.now()
            new_highlight_state = True
            success_message = 'Message highlighted successfully'
        
        message.save()

        # ===================================================================
        # START: REAL-TIME BROADCAST FIX
        # This section sends the update to all users in the chat room.
        # ===================================================================
        channel_layer = get_channel_layer()
        room = message.room
        chat_type_str = 'groups' if room.is_group else 'personal'
        room_group_name = f'chat_{chat_type_str}_{room.id}'

        print(f"[Highlight Toggle] Broadcasting to group: {room_group_name}")

        async_to_sync(channel_layer.group_send)(
            room_group_name,
            {
                'type': 'message_highlight', # This must match the handler in consumers.py
                'message_id': message.id,
                'is_highlighted': new_highlight_state,
                'user_id': request.user.id # The user who triggered the change
            }
        )
        # ===================================================================
        # END: REAL-TIME BROADCAST FIX
        # ===================================================================

        # The API response confirms the action to the original sender
        return JsonResponse({
            'success': True,
            'message': success_message,
            'is_highlighted': new_highlight_state
        })

    except Message.DoesNotExist:
        return JsonResponse({'success': False, 'error': 'Message not found'}, status=404)
    except Exception as e:
        print(f"Error in api_highlight_message: {e}") # For debugging
        return JsonResponse({'success': False, 'error': 'An unexpected server error occurred.'}, status=500)

@login_required
def api_delete_message(request, message_id):
    if request.method == 'POST':
        try:
            message = Message.objects.get(id=message_id)
            
            # Only the sender can delete their own message
            if message.user != request.user:
                return JsonResponse({'success': False, 'message': 'You can only delete your own messages'}, status=403)
            
            # Mark message as deleted instead of actually deleting it
            message.is_deleted = True
            message.deleted_by = request.user
            message.deleted_at = timezone.now()
            message.save()
            
            return JsonResponse({
                'success': True,
                'message': 'Message deleted successfully',
                'deleted_by': request.user.username
            })
        except Message.DoesNotExist:
            return JsonResponse({'success': False, 'message': 'Message not found'}, status=404)
    return JsonResponse({'success': False, 'message': 'Invalid request'}, status=400)

@login_required
def api_remove_group_member(request, group_id):
    if request.method != 'POST':
        return JsonResponse({'error': 'Method not allowed'}, status=405)
    try:
        group = ChatRoom.objects.get(id=group_id, is_group=True)
    except ChatRoom.DoesNotExist:
        return JsonResponse({'error': 'Group not found'}, status=404)
    # Only owner can remove members
    if group.created_by != request.user:
        return HttpResponseForbidden('Only group owner can remove members')
    try:
        data = json.loads(request.body)
        member_id = data.get('member_id')
        if not member_id:
            return JsonResponse({'error': 'Member ID required'}, status=400)
        if int(member_id) == group.created_by.id:
            return JsonResponse({'error': 'Owner cannot remove themselves. Delete the group instead.'}, status=400)
        member = User.objects.get(id=member_id)
        if member not in group.members.all():
            return JsonResponse({'error': 'User is not a member of the group'}, status=400)
        group.members.remove(member)
        
        # Create system message for removed member
        system_message_content = f"{member.username} removed by {request.user.username}"
        system_message = Message.objects.create(
            room=group,
            user=None,  # System message has no user
            content=system_message_content,
            is_system_message=True
        )
        
        # Send system message via WebSocket to all group members
        channel_layer = get_channel_layer()
        room_group_name = f'chat_group_{group.id}'
        async_to_sync(channel_layer.group_send)(
            room_group_name,
            {
                'type': 'chat_message',
                'message': {
                    'id': system_message.id,
                    'content': system_message.content,
                    'user_id': None,
                    'username': 'System',
                    'timestamp': system_message.timestamp.isoformat(),
                    'is_system_message': True
                }
            }
        )
        
        return JsonResponse({'success': True, 'message': f'Removed {member.username} from the group'})
    except User.DoesNotExist:
        return JsonResponse({'error': 'User not found'}, status=404)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=400)

@login_required
@require_http_methods(["POST"])
def api_change_password(request):
    data = json.loads(request.body)
    old_password = data.get('old_password')
    new_password = data.get('new_password')
    if not old_password or not new_password:
        return JsonResponse({'success': False, 'error': 'All password fields are required.'}, status=400)
    user = request.user
    if not user.check_password(old_password):
        return JsonResponse({'success': False, 'error': 'Old password is incorrect.'}, status=400)
    try:
        validate_password(new_password, user)
    except ValidationError as e:
        return JsonResponse({'success': False, 'error': e.messages[0]}, status=400)
    user.set_password(new_password)
    user.save()
    update_session_auth_hash(request, user)  # Keep user logged in
    return JsonResponse({'success': True})

@login_required
@login_required
def api_notifications(request):
    # Notifications are currently disabled
    return JsonResponse({'notifications': []})
    return JsonResponse({'error': 'Method not allowed'}, status=405)


@login_required
def api_message_file_encryption_data(request, message_id):
    """Get file encryption data for a specific message"""
    try:
        # Verify user has access to this message
        message = Message.objects.get(
            id=message_id,
            room__members=request.user,
            is_encrypted=True,
            sender_key_fingerprint='hybrid-file-encryption'
        )
        
        if message.encrypted_content:
            try:
                import json
                encrypted_file_data = json.loads(message.encrypted_content)
                return JsonResponse({
                    'success': True,
                    'encryptedFileData': encrypted_file_data
                })
            except (json.JSONDecodeError, KeyError):
                return JsonResponse({'error': 'Invalid encryption data'}, status=400)
        else:
            return JsonResponse({'error': 'No encryption data found'}, status=404)
            
    except Message.DoesNotExist:
        return JsonResponse({'error': 'Message not found or access denied'}, status=404)


@login_required
def api_owa_status(request):
    """
    Check OWA authentication status
    """
    return JsonResponse({
        'owa_authenticated': request.session.get('owa_authenticated', False),
        'owa_username_format': request.session.get('owa_username_format', ''),
        'login_time': request.session.get('owa_login_time', ''),
        'owa_url': 'https://192.168.150.109/owa/'
    })


@login_required
def api_owa_reauth(request):
    """
    Re-authenticate with OWA using stored credentials (if available)
    """
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            username = data.get('username', request.user.username)
            password = data.get('password')
            
            if not password:
                return JsonResponse({
                    'success': False, 
                    'error': 'Password required for OWA re-authentication'
                }, status=400)
            
            # Attempt OWA authentication
            owa_auth_result = authenticate_owa(username, password)
            if owa_auth_result:
                owa_session_data = store_owa_session(request.user, owa_auth_result)
                if owa_session_data:
                    request.session.update(owa_session_data)
                    request.session['owa_login_time'] = timezone.now().isoformat()
                    return JsonResponse({
                        'success': True,
                        'message': 'OWA authentication successful',
                        'owa_url': 'https://192.168.150.109/owa/'
                    })
            
            return JsonResponse({
                'success': False,
                'error': 'OWA authentication failed'
            }, status=401)
            
        except json.JSONDecodeError:
            return JsonResponse({'error': 'Invalid JSON'}, status=400)
        except Exception as e:
            return JsonResponse({
                'success': False,
                'error': f'Authentication error: {str(e)}'
            }, status=500)
    
    return JsonResponse({'error': 'Method not allowed'}, status=405)

#active user and total user api for login page
@csrf_exempt
def get_active_users_api_login(request):
    """Simple API to get active user count"""
    try:
        # Import here to avoid circular import issues
        from .models import ConnectionTracker
        count = ConnectionTracker.get_active_count()
        
        return JsonResponse({
            'active_users': count,
            'server_ip': '192.168.150.115:8001',  # Replace if IP has changed
            'timestamp': timezone.now().isoformat()
        })
    except Exception as e:
        print(f"Error in API: {e}")  # Debug error print
        return JsonResponse({
            'error': str(e),
            'server_ip': '192.168.150.115:8001'  # Replace if IP has changed
        }, status=500)

from django.views.decorators.http import require_GET

@require_GET
def api_total_users_login(request):
    """API endpoint to get total user count (for login page)"""
    User = get_user_model()
    return JsonResponse({'total_users': User.objects.count()})

@login_required
@require_http_methods(["POST", "PATCH"])
def api_edit_message(request, message_id):
    """
    API endpoint to edit an existing message and broadcast the change.
    """
    try:
        # Parse request body
        try:
            data = json.loads(request.body)
        except json.JSONDecodeError as e:
            return JsonResponse({'success': False, 'error': f'Invalid JSON: {str(e)}'}, status=400)

        new_content = data.get('content', '').strip()

        if not new_content:
            return JsonResponse({'success': False, 'error': 'Message content cannot be empty'}, status=400)

        # Get the message
        try:
            message = Message.objects.get(id=message_id)
        except Message.DoesNotExist:
            return JsonResponse({'success': False, 'error': 'Message not found'}, status=404)

        # Check authorization
        if message.user != request.user:
            return JsonResponse({'success': False, 'error': 'You can only edit your own messages'}, status=403)

        # Check if user is in the room
        if not message.room.members.filter(id=request.user.id).exists():
            return JsonResponse({'success': False, 'error': 'Access denied'}, status=403)

        # Update the content
        old_content = message.content
        message.content = new_content
        
        # CRITICAL FIX: Mark message as unencrypted (edited messages lose encryption)
        # Set encryption_version to 0 instead of None to satisfy NOT NULL constraint
        message.is_encrypted = False
        message.encrypted_content = ''  # Empty string instead of None
        message.encryption_version = 0  # 0 means "not encrypted" or "edited"
        message.encryption_iv = ''  # Empty string instead of None
        message.sender_key_fingerprint = ''  # Empty string instead of None
        
        message.save()

        print(f"[Edit Message] Message {message_id} updated: '{old_content}' -> '{new_content}'")

        # WebSocket Broadcast Logic
        channel_layer = get_channel_layer()
        room = message.room
        chat_type_str = 'groups' if room.is_group else 'personal'
        room_group_name = f'chat_{chat_type_str}_{room.id}'

        print(f"[Edit Message] Broadcasting to {room_group_name}")

        async_to_sync(channel_layer.group_send)(
            room_group_name,
            {
                'type': 'message_edit',
                'message_id': message.id,
                'content': new_content,
                'user_id': request.user.id,
                'room_id': room.id
            }
        )

        return JsonResponse({
            'success': True,
            'message': 'Message updated successfully',
            'updated_content': new_content
        })

    except Exception as e:
        print(f"[Edit Message] Unexpected error: {str(e)}")
        import traceback
        traceback.print_exc()
        return JsonResponse({'success': False, 'error': f'Server error: {str(e)}'}, status=500)
# --- NEW API ENDPOINTS ---

@login_required
@require_http_methods(["GET"])
def api_admin_users(request):
    if not (request.user.is_staff or request.user.is_superuser):
        return JsonResponse({'error': 'Unauthorized'}, status=403)
        
    profiles = UserProfile.objects.select_related('user').all().order_by('-user__date_joined')
    data = []
    for p in profiles:
        data.append({
            'id': p.user.id,
            'username': p.user.username,
            'first_name': p.user.first_name,
            'last_name': p.user.last_name,
            'email': p.user.email,
            'room_number': p.room_number,
            'department': p.department,
            'emp_id': p.emp_id,
            'ip_address': p.ip_address,
            'mobile_number': p.mobile_number,
            'is_approved': p.is_approved,
            'is_active': p.user.is_active,
            'date_joined': p.user.date_joined.isoformat()
        })
    return JsonResponse({'users': data})

@login_required
@require_http_methods(["POST"])
def api_admin_approve_user(request, user_id):
    if not (request.user.is_staff or request.user.is_superuser):
        return JsonResponse({'error': 'Unauthorized'}, status=403)
        
    try:
        user = User.objects.get(id=user_id)
        data = json.loads(request.body)
        approve = data.get('approve', True)
        
        user.is_active = approve
        user.save()
        
        profile = user.userprofile
        profile.is_approved = approve
        profile.save()
        
        return JsonResponse({'success': True, 'is_approved': approve})
    except User.DoesNotExist:
        return JsonResponse({'error': 'User not found'}, status=404)

@login_required
def api_feedback(request):
    if request.method == 'GET':
        if request.user.is_staff or request.user.is_superuser:
            feedbacks = Feedback.objects.select_related('user').all().order_by('-created_at')
        else:
            feedbacks = Feedback.objects.filter(user=request.user).order_by('-created_at')
            
        data = []
        for f in feedbacks:
            data.append({
                'id': f.id,
                'username': f.user.username,
                'message': f.message,
                'is_solved': f.is_solved,
                'created_at': f.created_at.isoformat()
            })
        return JsonResponse({'feedbacks': data})
        
    elif request.method == 'POST':
        data = json.loads(request.body)
        message = data.get('message', '').strip()
        if not message:
            return JsonResponse({'error': 'Message cannot be empty'}, status=400)
            
        Feedback.objects.create(user=request.user, message=message)
        return JsonResponse({'success': True})

@login_required
@require_http_methods(["POST"])
def api_admin_solve_feedback(request, feedback_id):
    if not (request.user.is_staff or request.user.is_superuser):
        return JsonResponse({'error': 'Unauthorized'}, status=403)
        
    try:
        feedback = Feedback.objects.get(id=feedback_id)
        data = json.loads(request.body)
        feedback.is_solved = data.get('is_solved', True)
        feedback.save()
        return JsonResponse({'success': True})
    except Feedback.DoesNotExist:
        return JsonResponse({'error': 'Feedback not found'}, status=404)

@login_required
def api_notes(request):
    if request.method == 'GET':
        notes = Note.objects.filter(user=request.user).order_by('-updated_at')
        data = []
        for n in notes:
            data.append({
                'id': n.id,
                'title': n.title,
                'content': n.content,
                'updated_at': n.updated_at.isoformat()
            })
        return JsonResponse({'notes': data})
        
    elif request.method == 'POST':
        data = json.loads(request.body)
        title = data.get('title', '').strip()
        content = data.get('content', '').strip()
        
        if not title:
            return JsonResponse({'error': 'Title is required'}, status=400)
            
        note = Note.objects.create(user=request.user, title=title, content=content)
        return JsonResponse({'success': True, 'id': note.id})

@login_required
@require_http_methods(["POST", "DELETE"])
def api_note_detail(request, note_id):
    try:
        note = Note.objects.get(id=note_id, user=request.user)
        
        if request.method == 'POST':
            data = json.loads(request.body)
            note.title = data.get('title', note.title)
            note.content = data.get('content', note.content)
            note.save()
            return JsonResponse({'success': True})
            
        elif request.method == 'DELETE':
            note.delete()
            return JsonResponse({'success': True})
            
    except Note.DoesNotExist:
        return JsonResponse({'error': 'Note not found'}, status=404)

@login_required
@require_http_methods(["POST"])
def api_archive_chat(request, chat_id):
    try:
        room = ChatRoom.objects.get(id=chat_id, members=request.user)
        
        data = json.loads(request.body)
        archive = data.get('archive', True)
        
        if archive:
            ArchivedChat.objects.get_or_create(user=request.user, chat_room=room)
        else:
            ArchivedChat.objects.filter(user=request.user, chat_room=room).delete()
            
        return JsonResponse({'success': True, 'archived': archive})
    except ChatRoom.DoesNotExist:
        return JsonResponse({'error': 'Chat not found'}, status=404)

