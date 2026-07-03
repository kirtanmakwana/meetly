import os
import traceback
from django.conf import settings
from django.shortcuts import render,get_object_or_404
from django.contrib.auth.decorators import login_required
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework import status
from django.contrib.auth import logout
from django.shortcuts import redirect
from rest_framework import viewsets
from rest_framework.decorators import action
from django.core.signing import TimestampSigner
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json
import base64
from .models import DashboardPreference, UserWidget
# from .serializers import TodoSerializer, CalendarEventSerializer # Removed Todo/Calendar
import requests
from .consumers import ConnectionTracker
import time
from django.utils import timezone
from datetime import timedelta








@login_required
def dashboard_home(request):
    signer = TimestampSigner()
    token = signer.sign(str(request.user.pk))

    # --- Combine ALL data into a single context dictionary for the template ---
    context = {
        'user': request.user,
        'token': token,
    }

    return render(request, 'dashboard/dashboard.html', context)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def api_dashboard_data(request):
    """API endpoint that requires JWT authentication"""
    
    return Response({
        'message': 'Welcome to the dashboard!',
        'user_id': request.user.id,
        'username': request.user.username,
        'is_authenticated': True,
    })

# @login_required
# def dashboard_home(request):
#     signer = TimestampSigner()
#     token = signer.sign(request.user.pk)
#     """Dashboard home view - requires login"""
#     # Fetch latest 5 inbox emails (received by user, not deleted, not draft)
#     deleted_ids = EmailUserStatus.objects.filter(user=request.user, is_deleted=True).values_list('email_id', flat=True)
#     emails = Email.objects.filter(
#         recipients=request.user,
#         is_deleted=False,
#         is_draft=False
#     ).exclude(id__in=deleted_ids).order_by('-sent_at').distinct()[:5]
#     mail_data = [
#         {
#             'sender': e.sender.username,
#             'subject': e.subject,
#             'sent_at': e.sent_at,
#         } for e in emails
#     ]
#     context = {
#         'user': request.user,
#         'access_token': request.session.get('access_token', 'No token'),
#         'token': request.session.get('refresh_token', 'No token'),
#         'mail_data': mail_data,
#     }
#     print(context,'-=-===-=-')
#     return render(request, 'dashboard/dashboard.html', {"token":token, "mail_data": mail_data})


# @api_view(['GET'])
# @permission_classes([IsAuthenticated])
# def api_dashboard_data(request):
#     """API endpoint that requires JWT authentication"""
#     return Response({
#         'message': 'Welcome to the dashboard!',
#         'user_id': request.user.id,
#         'username': request.user.username,
#         'is_authenticated': True
#     })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def api_profile(request):
    """API endpoint to get user profile"""
    return Response({
        'user_id': request.user.id,
        'username': request.user.username,
        'email': request.user.email,
        'first_name': request.user.first_name,
        'last_name': request.user.last_name,
        'date_joined': request.user.date_joined,
        'last_login': request.user.last_login,
    })


def logout_view(request):
    """Logs out the user and redirects to login page"""
    logout(request)
    return redirect('/login')





# number of active users API
@csrf_exempt
def get_active_users_api(request):
    """Simple API to get active user count"""
    # Replace if IP has changed - API running on 192.168.150.114:8090
    try:
        count = ConnectionTracker.get_active_count()
        
        # DEBUG PRINTS - Replace if IP has changed
        print(f"API called from 192.168.150.115:8001")
        print(f"Current active users count: {count}")
        print(f"Timestamp: {time.time()}")
        
        return JsonResponse({
            'active_users': count,
            'server_ip': '192.168.150.115:8001',  # Replace if IP has changed
            'debug': f'Count: {count}, Time: {time.time()}'
        })
    except Exception as e:
        print(f" Error in API: {e}")  # Debug error print
        return JsonResponse({
            'error': str(e),
            'server_ip': '192.168.150.115:8001'  # Replace if IP has changed
        }, status=500)
    
# # Eanumodan api
# def fetch_content(request):
#     li=[]
#     if request.method == 'GET':
#         url="http://159.15.2.190/eanumodanCommonData/api/Eanumodan/GetLaptop?pno=52246R/"
#         # try:
#         Response = requests.get(url)
#         # print(type(Response.content))
#         b=Response.content
#         a = json.loads(b.decode('utf-8'))
#         print(type(a))
#         # print("eanumodan data >>>>>>>>>>>>>>>>>>>",a)
#         # print(a,type(a))
#         # print(a['allDataResponse'])
#         # data = a['allDataResponse']
#         data =a 
#         for i in data :
#             get_data = data['allDataResponse']
#             # print("+==============================================",get_data)
#             li.append(get_data)
#         print(type(data))
#         json_data = json.dumps(data)
#         # print(li[1]['],'=-=-=-')
#         li_api = li[0][0]['eanumodanData'][0]
#     return JsonResponse({'status': 'success', 'api_data': li_api})

#         # print(json_data,type(json_data))
#         # return json_data
#     # return JsonResponse(data)
#     # return JsonResponse({'status': 'success', 'normal_string': data})
#     # return render(request, 'dashboard/dashboard.html', {"api_data":li_api})
    

# # Esamman API
# def esamman_fetch_content(request):
#     li=[]
#     if request.method == 'GET':
#         url="http://159.15.2.173/EsammanApi/api/inbox/GetSammanInboxCount?pno=41147R"
#         Response = requests.get(url)
#         b=Response.content
#         print(type(b))
#         # print("esamman data >>>>>>>>>>>>>>>>>>>",b)
#         a = json.loads(b.decode('utf-8'))
#         data = a["data"]
#         b = data[0]
#         # for i in data:
#         # get_data = data["data"]
#         # print(b,'-============================')
#         # li.append(get_data)
#         # print(type(data))
#         json_data = json.dumps(b)
#         # li_api = li['data']
#         # print("ESAMMAN LIST >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>> ",li_api)
#     return JsonResponse({'status': 'success', "esapi_data":b})
#     # return render(request, 'dashboard/dashboard.html')

# # FVSCS API
# def FVSCS_fetch_content(request):
#     li=[]
#     if request.method == 'GET':
#         url="http://159.15.2.247/NIPUN/api/CDCNSAPI/GetpostforCommanData?PostStatus=new"
#         Response = requests.get(url)
#         b=Response.content
#         print(type(b))
#         a = json.loads(b.decode('utf-8'))
#         data = a["data"]
#         b = data[0]
#         # print("fvsc>>>>>>>>>>>>>>>>>>> ::::::::::::::",b)
#         for i in b['postsforReview']:
#             li.append(i)
#     print(li[0],'p--------------------------=')
#     return JsonResponse({'status': 'success', "fvscsapi_data":li[0]})


#             # print(">>>>>>>>>>>>>>>>>>>>>???????????????????? fvscs",i)

#         # json_data = json.dumps(b)
#         # # li_api = li['data']
#         # # print("ESAMMAN LIST >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>> ",li_api)
#     # return render(request, 'dashboard/dashboard.html')


# # CNS API
# def CNS_fetch_content(request):
#     li=[]
#     if request.method == 'GET':
#         url="http://159.15.2.164/FVSCS_COUNT/api/inbox/GetfvscsInboxCount?pno=41595h"
#         Response = requests.get(url)
#         b=Response.content
#         # print(type(b))
#         print("cns data >>>>>>>>>>>>>>>>>>>",b)
#         a = json.loads(b.decode('utf-8'))
#         # data =a 
#         # for i in data :
#         #     get_data = data['3.............']
#         #     print(get_data)
#         #     li.append(get_data)
#         # print(type(data))
#         # json_data = json.dumps(data)
#         # li_api = li[0][0]['3.......................'][0]
#     # return render(request, 'dashboard/dashboard.html', {"cnsapi_data":li_api})
#     # return render(request, 'dashboard/dashboard.html')
#     print(a['data'][0],'-==============================')
#     print(type(a['data'][0]))
#     return JsonResponse({'status': 'success', "cns_Form":a['data']})






#######mj: for saving the state
@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated])
def dashboard_preferences(request):
    """Get or update dashboard preferences"""
    if request.method == 'GET':
        # Get or create preferences
        prefs, created = DashboardPreference.objects.get_or_create(user=request.user)
        return Response({
            'theme': prefs.theme,
            'sidebar_bg_enabled': prefs.sidebar_bg_enabled,
            'sidebar_bg_index': prefs.sidebar_bg_index,
            'dashboard_bg_enabled': prefs.dashboard_bg_enabled,
            'dashboard_bg_image': prefs.dashboard_bg_image,
            'more_sidebar_open': prefs.more_sidebar_open,
        })
    
    elif request.method == 'POST':
        prefs, created = DashboardPreference.objects.get_or_create(user=request.user)
        
        # Update fields if provided
        if 'theme' in request.data:
            prefs.theme = request.data['theme']
        if 'sidebar_bg_enabled' in request.data:
            prefs.sidebar_bg_enabled = request.data['sidebar_bg_enabled']
        if 'sidebar_bg_index' in request.data:
            prefs.sidebar_bg_index = request.data['sidebar_bg_index']
        if 'dashboard_bg_enabled' in request.data:
            prefs.dashboard_bg_enabled = request.data['dashboard_bg_enabled']
        if 'dashboard_bg_image' in request.data:
            prefs.dashboard_bg_image = request.data['dashboard_bg_image']
        if 'more_sidebar_open' in request.data:
            prefs.more_sidebar_open = request.data['more_sidebar_open']
        
        prefs.save()
        return Response({'status': 'success', 'message': 'Preferences saved'})


@api_view(['GET', 'POST', 'DELETE'])
@permission_classes([IsAuthenticated])
def user_widgets(request):
    """Manage user widgets"""
    if request.method == 'GET':
        # Get all visible widgets for this user
        widgets = UserWidget.objects.filter(user=request.user, is_visible=True)
        return Response({
            'widgets': [w.widget_id for w in widgets]
        })
    
    elif request.method == 'POST':
        # Add a widget
        widget_id = request.data.get('widget_id')
        if not widget_id:
            return Response({'error': 'widget_id required'}, status=status.HTTP_400_BAD_REQUEST)
        
        widget, created = UserWidget.objects.get_or_create(
            user=request.user,
            widget_id=widget_id,
            defaults={'is_visible': True}
        )
        if not created:
            widget.is_visible = True
            widget.save()
        
        return Response({'status': 'success', 'message': 'Widget added'})
    
    elif request.method == 'DELETE':
        # Remove a widget
        widget_id = request.data.get('widget_id')
        if not widget_id:
            return Response({'error': 'widget_id required'}, status=status.HTTP_400_BAD_REQUEST)
        
        UserWidget.objects.filter(user=request.user, widget_id=widget_id).update(is_visible=False)
        return Response({'status': 'success', 'message': 'Widget removed'})
######saving state end here
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def api_stub_empty(request):
    """Stub endpoint returning empty data for unimplemented features."""
    return Response({'success': True, 'results': [], 'count': 0, 'mails': [], 'events': [], 'todos': []})

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def api_full_directory(request):
    """Return a full list of all users for the directory cache.
    
    Response uses 'contacts' key (not 'users') to match what directory_cache.js expects:
        data.success, data.contacts, data.count
    Also adds 'name' field as an alias for 'full_name' for filterContacts() compatibility.
    """
    from django.contrib.auth import get_user_model
    User = get_user_model()
    users = User.objects.filter(is_active=True).values('id', 'username', 'first_name', 'last_name', 'email')
    data = []
    for u in users:
        full_name = f"{u['first_name']} {u['last_name']}".strip() or u['username']
        data.append({
            'id': u['id'],
            'username': u['username'],
            'name': full_name,          # used by filterContacts() in directory_cache.js
            'full_name': full_name,
            'first_name': u['first_name'],
            'last_name': u['last_name'],
            'email': u['email'] or '',
        })
    return Response({'success': True, 'contacts': data, 'count': len(data)})
