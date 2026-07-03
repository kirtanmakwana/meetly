#!/bin/bash

# Activate virtual environment
source venv/bin/activate

# Collect static files
python manage.py collectstatic --noinput

# Run Daphne server with SSL
daphne -e ssl:8003:interface=192.168.7.95:privateKey=key.pem:certKey=cert.pem chatproj.asgi:application
    