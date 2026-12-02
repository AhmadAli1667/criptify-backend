-- Database schema. Run once in Supabase -> SQL Editor.
-- Row Level Security is on with no policies: only the backend (service key) can read/write.

create table profiles (
  id              uuid primary key references auth.users on delete cascade,
  email           text not null,
  tier            int  not null default 1 check (tier between 1 and 3),  -- 1 Member, 2 Manager, 3 Admin
  public_key      text not null,   -- RSA public key (PEM)
  private_key_enc text not null,   -- RSA private key, AES-encrypted
  created_at      timestamptz not null default now()
);

create table files (
  id           uuid primary key default gen_random_uuid(),
  owner_id     uuid not null references profiles on delete cascade,
  name         text not null,
  mime_type    text not null,
  size         bigint not null,
  storage_path text not null,      -- encrypted blob in the storage bucket
  sha256       text not null,      -- hash of the original file
  signature    text not null,      -- owner's RSA signature of the hash
  wrapped_key  text not null,      -- AES key, encrypted with the server RSA key
  created_at   timestamptz not null default now()
);

create table access_requests (
  id                uuid primary key default gen_random_uuid(),
  file_id           uuid not null references files on delete cascade,
  requester_id      uuid not null references profiles on delete cascade,
  reason            text not null default '',
  status            text not null default 'pending' check (status in ('pending', 'approved', 'denied')),
  approver_tier     int  not null,               -- who may decide after escalation
  escalation_level  int  not null default 0,     -- 0 = owner only
  last_escalated_at timestamptz not null default now(),
  decided_by        uuid references profiles on delete set null,
  decided_at        timestamptz,
  expires_at        timestamptz,                 -- access end time once approved
  access_mode       text not null default 'download' check (access_mode in ('download', 'preview')),
  used_at           timestamptz,                 -- download done, or preview session started
  created_at        timestamptz not null default now()
);

create table access_tokens (
  id         uuid primary key default gen_random_uuid(),
  request_id uuid not null references access_requests on delete cascade,
  file_id    uuid not null references files on delete cascade,
  user_id    uuid not null references profiles on delete cascade,
  token_hash text not null unique,               -- SHA-256 of the token, never the token itself
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create table audit_logs (
  id         bigint generated always as identity primary key,
  user_id    uuid references profiles on delete set null,
  file_id    uuid references files on delete set null,
  action     text not null,
  detail     text not null default '',
  created_at timestamptz not null default now()
);

create table broadcasts (
  id         uuid primary key default gen_random_uuid(),
  author_id  uuid not null references profiles on delete cascade,
  message    text not null,
  created_at timestamptz not null default now()
);

alter table profiles        enable row level security;
alter table files           enable row level security;
alter table access_requests enable row level security;
alter table access_tokens   enable row level security;
alter table audit_logs      enable row level security;
alter table broadcasts      enable row level security;

-- Private bucket for encrypted files.
insert into storage.buckets (id, name, public) values ('encrypted-files', 'encrypted-files', false);
