"""Entry point for WSGI servers (PythonAnywhere) and `flask --app wsgi ...`.

Settings are read from a .env file next to this one (never committed to git),
then from the real environment.
"""
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass

from app import create_app  # noqa: E402

app = create_app()
