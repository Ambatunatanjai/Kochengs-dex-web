"""WSGI entry point untuk gunicorn/uWSGI."""

from web import create_app

app = create_app()
