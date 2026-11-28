# Criptify Backend

FastAPI API for Criptify, a secure file sharing system. Files stay on the server, encrypted. Only permissions are shared.
Frontend: [criptify-frontend](https://github.com/AhmadAli1667/criptify-frontend)

## How it works

**Upload:** SHA-256 hash → owner signs the hash (RSA-PSS) → file encrypted with its own AES-256-GCM key → that key is wrapped with the server's RSA key (OAEP) → encrypted file saved to Supabase Storage.

**Access:** A user requests a file. They never see who can approve it. The server sends the request to the owner. If there's no answer within 24h, it escalates one tier up (Member → Manager → Admin). Once approved, the requester gets a time-limited token (1h / 6h / 24h by their tier). Only the token's hash is stored.

**Download:** Owner or valid token only. The server decrypts, re-hashes and verifies the signature. The result is sent as `X-Integrity` and `X-Signature` headers.

**Also:** Full audit log, suspicious-activity flags (5+ bad tokens or 10+ requests in 10 min), 1000 requests/hour per endpoint per IP, and broadcasts from tier 2+.

## Folders

```
app/
  main.py        app setup, CORS, scheduler
  core/          config, database, auth, time helpers
  crypto/        aes, rsa_keys, signatures, hashing, encoding
  services/      audit, escalation, tokens, suspicious, keys, lookup
  middleware/    rate_limit
  routers/       files, requests, audit, broadcasts, users
schema.sql       database tables (run in Supabase)
generate_keys.py creates the two server secrets
```

## Setup

1. Create a Supabase project. Run `schema.sql` in the SQL Editor.
   For a demo, turn off **Authentication → Providers → Email → Confirm email**.
2. `python generate_keys.py`. Copy `.env.example` to `.env` and fill it in.
3. `pip install -r requirements.txt`
4. `uvicorn app.main:app --reload`, then open http://localhost:8000/docs
5. Make yourself admin (Supabase SQL Editor), after logging in once:
   `update profiles set tier = 3 where email = 'you@example.com';`

## Deploy (Render, free)

New → Blueprint → pick this repo (`render.yaml`). Enter the env values. Set `FRONTEND_URL` to the Vercel URL.
The free server sleeps after 15 min. Opening the frontend wakes it (about 30 to 60 s).
