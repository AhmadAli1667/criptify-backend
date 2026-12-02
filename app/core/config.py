"""
Settings. Read from environment variables (.env locally, Render dashboard in production).
"""
import os

from dotenv import load_dotenv

load_dotenv()

# Supabase (database + file storage). Service key = full access, backend only.
SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]

# Frontend address(es) allowed to call this API. Comma-separated.
FRONTEND_URLS = os.getenv("FRONTEND_URL", "http://localhost:5173").split(",")

# Server RSA private key (PEM). Wraps every file's AES key.
SERVER_RSA_PRIVATE_KEY = os.environ["SERVER_RSA_PRIVATE_KEY"].replace("\\n", "\n")

# 32-byte AES key (base64). Encrypts users' private signing keys in the database.
KEY_ENCRYPTION_KEY = os.environ["KEY_ENCRYPTION_KEY"]

BUCKET = "encrypted-files"

# Largest file accepted (Supabase free storage allows 50 MB per file).
MAX_UPLOAD_BYTES = 50 * 1024 * 1024

# Hours a request waits before moving to the next tier. Set to 0.01 for a quick demo.
ESCALATION_HOURS = float(os.getenv("ESCALATION_HOURS", "24"))

# Rate limit: requests per endpoint, per client IP, per window.
RATE_LIMIT = 1000
RATE_WINDOW_SECONDS = 3600

# Seconds a logged-in user is remembered before checking Supabase again.
USER_CACHE_SECONDS = 300

# Tiers: 1 = Member, 2 = Manager, 3 = Admin.
MAX_TIER = 3

# Hours an approved request stays open to be used, based on the requester's tier.
# A download can be used once in that time.
TOKEN_HOURS = {1: 1, 2: 6, 3: 24}

# Minutes a preview stays open once started, based on the requester's tier.
PREVIEW_MINUTES = {1: 10, 2: 30, 3: 60}

# File types the app can show in its read-only viewer.
PREVIEW_TYPES = ("text/", "image/", "video/", "audio/", "application/pdf", "application/json")
