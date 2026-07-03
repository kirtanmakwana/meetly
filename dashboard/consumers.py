import json
import redis
import time
from channels.generic.websocket import AsyncWebsocketConsumer
from django.conf import settings
from asgiref.sync import sync_to_async

# Replace if IP has changed - Redis on localhost (since Redis only accepts local connections)
redis_client = redis.Redis(
    host='localhost',  # Use localhost instead of 192.168.150.138
    port=6379,
    db=0,
    decode_responses=True
)

class ConnectionTracker:
    """Tracks active WebSocket connections using Redis"""
    
    @staticmethod
    def add_connection(user_id=None, session_key=None):
        """Add a new connection"""
        connection_id = f"{user_id or 'anonymous'}:{session_key or int(time.time())}"
        redis_client.hset('active_connections', connection_id, time.time())
        return connection_id
    
    @staticmethod
    def remove_connection(connection_id):
        """Remove a connection"""
        redis_client.hdel('active_connections', connection_id)
    
    @staticmethod
    def get_active_count():
        """Get count of active connections"""
        # Clean up stale connections (older than 5 minutes)
        current_time = time.time()
        connections = redis_client.hgetall('active_connections')
        
        stale_connections = []
        for conn_id, timestamp in connections.items():
            if current_time - float(timestamp) > 300:  # 5 minutes
                stale_connections.append(conn_id)
        
        if stale_connections:
            redis_client.hdel('active_connections', *stale_connections)
        
        return redis_client.hlen('active_connections')
    
    @staticmethod
    def update_check_timestamp(connection_id): # Updates timestamp to show connection is still alive
        """Update connection heartbeat"""
        if redis_client.hexists('active_connections', connection_id):
            redis_client.hset('active_connections', connection_id, time.time())


class UserCountConsumer(AsyncWebsocketConsumer):
    """WebSocket consumer for tracking active users"""
    
    async def connect(self):
        # Replace if IP has changed - Accepting connection on 192.168.150.138:8050
        await self.accept()
        
        # Track this connection
        user = self.scope.get('user')
        user_id = user.id if user and user.is_authenticated else None
        session = self.scope.get('session')
        session_key = session.session_key if session else None
        
        # Add connection to tracker
        self.connection_id = await sync_to_async(ConnectionTracker.add_connection)(user_id, session_key)
        
        # Send initial active user count
        active_count = await sync_to_async(ConnectionTracker.get_active_count)()
        await self.send(text_data=json.dumps({
            'type': 'user_count',
            'count': active_count,
            'server_ip': 'WebSocket: 192.168.150.115:8001, Redis: localhost:6379'  # Replace if IP has changed
        }))
    
    async def disconnect(self, close_code):
        # Replace if IP has changed - Removing connection from 192.168.150.138:8050
        if hasattr(self, 'connection_id'):
            await sync_to_async(ConnectionTracker.remove_connection)(self.connection_id)
    
    async def receive(self, text_data):
        # Replace if IP has changed - Receiving data on 192.168.150.138:8050
        try:
            data = json.loads(text_data)
            
            # Update heartbeat for this connection
            if hasattr(self, 'connection_id'):
                await sync_to_async(ConnectionTracker.update_check_timestamp)(self.connection_id)
            
            # Handle different message types
            if data.get('type') == 'heartbeat':
                # Send back user count with heartbeat response
                active_count = await sync_to_async(ConnectionTracker.get_active_count)()
                await self.send(text_data=json.dumps({
                    'type': 'user_count',
                    'count': active_count,
                    'server_ip': '192.168.150.115:8001'  # Replace if IP has changed
                }))
            
            elif data.get('type') == 'get_count':
                # Manual request for user count
                active_count = await sync_to_async(ConnectionTracker.get_active_count)()
                await self.send(text_data=json.dumps({
                    'type': 'user_count',
                    'count': active_count,
                    'timestamp': time.time(),
                    'server_ip': '192.168.150.115:8001'  # Replace if IP has changed
                }))
                
        except json.JSONDecodeError:
            # Handle invalid JSON
            await self.send(text_data=json.dumps({
                'type': 'error',
                'message': 'Invalid JSON received',
                'server_ip': '192.168.150.115:8001'  # Replace if IP has changed
            }))
