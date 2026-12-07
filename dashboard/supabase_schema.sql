-- Run once in Supabase → SQL Editor. Creates the table the extension writes to.
create table if not exists public.threat_events (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  client_id text,
  domain text,
  verdict text,
  risk_score int,
  attack_type text,
  vectors text[],
  spoofed_brand text,
  ml_prob real,
  domain_age_days int,
  detection_route text,
  user_label text
);

alter table public.threat_events enable row level security;

-- The extension (anon key) may only INSERT; it cannot read or change rows.
create policy "anon can insert" on public.threat_events for insert to anon with check (true);

-- Dashboard reads: simplest option is a read policy for anon (data is domain-level and anonymous).
-- For anything beyond a class demo, remove this and read via Supabase Auth or a server-side key instead.
create policy "anon can read" on public.threat_events for select to anon using (true);

create index if not exists threat_events_created_idx on public.threat_events (created_at desc);
