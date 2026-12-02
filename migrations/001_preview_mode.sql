-- Adds preview or download access and one-time use. Run once in Supabase -> SQL Editor.
alter table access_requests
  add column if not exists access_mode text not null default 'download' check (access_mode in ('download', 'preview')),
  add column if not exists used_at timestamptz;
