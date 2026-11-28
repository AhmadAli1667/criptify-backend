"""
Shared Supabase client (service key). Used for database tables and file storage.
"""
from supabase import create_client

from app.core.config import SUPABASE_SERVICE_KEY, SUPABASE_URL

supabase = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)
