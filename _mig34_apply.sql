-- ============================================================
-- JTMBC 34 · 회원 간 채팅·검색 허용 역할에 서류대기(pending_reporter)·예비합격자(pre_passed) 추가
--
--   바뀌는 것 (33_member_chat.sql 의 역할 목록만 넓힌다. 그 밖의 규칙은 그대로)
--     기존 허용 역할: reader, idea_provider, pre_reporter, reporter, admin
--     새 허용 역할  : + pending_reporter(서류대기), pre_passed(예비 합격자)
--     → profiles.role 7종 전부가 채팅·검색 대상이 된다. 단 blocked = true 는 종전대로 제외.
--
--   손대는 함수 (33 에서 역할 목록이 들어간 곳 전부 — 5곳)
--     1) is_chat_member()                     내 채팅 자격 (RLS 3개 정책·overview·summary 가 사용)
--     2) jtmbc_chat_can_read(uuid)            메시지 열람 자격
--     3) jtmbc_search_chat_members(text)      검색 결과에 나올 수 있는 회원
--     4) jtmbc_chat_request(uuid)             요청 대상 회원 자격
--     5) jtmbc_chat_send(uuid, text)          대화 상대 회원 자격
--
--   바뀌지 않는 것
--     · 차단 회원(blocked = true)은 검색·요청·전송·열람 모두 계속 불가
--     · 수락 전 열람·전송 차단, 요청자 본인 수락 차단, 테이블 쓰기 권한 없음(RPC 전용),
--       anon 실행 불가, 검색은 정확 일치·최대 10건·반환 컬럼 4개 — 그대로
--
--   시험: 34_member_chat_allow_candidates.test.sql (begin; … rollback;)
--   되돌리기: 33_member_chat.sql 의 해당 5개 함수를 다시 실행하면 된다.
-- ============================================================

-- ------------------------------------------------------------
-- 1) 내 채팅 자격
-- ------------------------------------------------------------
create or replace function public.is_chat_member() returns boolean
language sql stable security definer set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.blocked = false
      and p.role in ('reader', 'idea_provider', 'pre_reporter', 'pending_reporter', 'pre_passed', 'reporter', 'admin')
  );
$$;
revoke all on function public.is_chat_member() from public;
revoke all on function public.is_chat_member() from anon;
grant execute on function public.is_chat_member() to authenticated;

-- ------------------------------------------------------------
-- 2) 메시지 열람 자격
-- ------------------------------------------------------------
create or replace function public.jtmbc_chat_can_read(p_thread uuid) returns boolean
language sql stable security definer set search_path = public, pg_temp
as $$
  select exists (
    select 1
      from public.chat_threads t
      join public.profiles p on p.id = auth.uid()
     where t.id = p_thread
       and t.status = 'accepted'
       and p.blocked = false
       and p.role in ('reader', 'idea_provider', 'pre_reporter', 'pending_reporter', 'pre_passed', 'reporter', 'admin')
       and auth.uid() in (t.user_a, t.user_b)
  );
$$;
revoke all on function public.jtmbc_chat_can_read(uuid) from public;
revoke all on function public.jtmbc_chat_can_read(uuid) from anon;
grant execute on function public.jtmbc_chat_can_read(uuid) to authenticated;

-- ------------------------------------------------------------
-- 3) 회원 검색 (정확 일치 · 최대 10건 · 개인정보 비노출)
-- ------------------------------------------------------------
create or replace function public.jtmbc_search_chat_members(p_query text)
returns table (user_id uuid, username text, full_name text, role text)
language plpgsql stable security definer set search_path = public, pg_temp
as $$
declare
  v_q text := btrim(coalesce(p_query, ''));
begin
  if v_q = '' then
    return;
  end if;
  if char_length(v_q) > 40 then
    return;
  end if;
  if auth.uid() is null or not public.is_chat_member() then
    return;
  end if;

  return query
    select p.id, p.username, p.real_name, p.role
      from public.profiles p
     where p.id <> auth.uid()
       and p.blocked = false
       and p.role in ('reader', 'idea_provider', 'pre_reporter', 'pending_reporter', 'pre_passed', 'reporter', 'admin')
       and (lower(p.username) = lower(v_q) or lower(btrim(p.real_name)) = lower(v_q))
     order by p.username
     limit 10;
end;
$$;
revoke all on function public.jtmbc_search_chat_members(text) from public;
revoke all on function public.jtmbc_search_chat_members(text) from anon;
grant execute on function public.jtmbc_search_chat_members(text) to authenticated;

-- ------------------------------------------------------------
-- 4) 대화 요청
-- ------------------------------------------------------------
create or replace function public.jtmbc_chat_request(p_peer uuid)
returns table (thread_id uuid, thread_status text)
language plpgsql security definer set search_path = public, pg_temp
as $$
declare
  v_uid uuid := auth.uid();
  v_role text;
  v_blocked boolean;
  v_a uuid;
  v_b uuid;
  v_tmp uuid;
  v_row public.chat_threads%rowtype;
  v_recent int;
begin
  if v_uid is null or not public.is_chat_member() then
    raise exception '채팅은 로그인한 회원만 이용할 수 있습니다.';
  end if;
  if p_peer is null then
    raise exception '대화를 요청할 회원을 찾을 수 없습니다.';
  end if;
  if p_peer = v_uid then
    raise exception '본인에게는 대화를 요청할 수 없습니다.';
  end if;

  select p.role, p.blocked into v_role, v_blocked
    from public.profiles p where p.id = p_peer;
  if v_role is null then
    raise exception '대화를 요청할 회원을 찾을 수 없습니다.';
  end if;
  if v_blocked or v_role not in ('reader', 'idea_provider', 'pre_reporter', 'pending_reporter', 'pre_passed', 'reporter', 'admin') then
    raise exception '이 회원에게는 대화를 요청할 수 없습니다.';
  end if;

  -- 요청 도배 방지: 최근 1시간 내 새로 만든 요청 20건까지
  select count(*) into v_recent
    from public.chat_threads t
   where t.requested_by = v_uid
     and t.created_at > now() - interval '1 hour';
  if v_recent >= 20 then
    raise exception '대화 요청을 너무 많이 보냈어요. 잠시 뒤 다시 시도해 주세요.';
  end if;

  v_a := v_uid;
  v_b := p_peer;
  if v_a > v_b then
    v_tmp := v_a; v_a := v_b; v_b := v_tmp;
  end if;

  select * into v_row
    from public.chat_threads t
   where t.user_a = v_a and t.user_b = v_b
   for update;

  if v_row.id is not null then
    if v_row.status = 'accepted' then
      raise exception '이미 대화 중인 회원입니다.';
    end if;
    if v_row.status = 'pending' and v_row.requested_by = v_uid then
      raise exception '이미 요청을 보냈어요. 상대의 수락을 기다려 주세요.';
    end if;
    if v_row.status = 'pending' and v_row.requested_by <> v_uid then
      raise exception '상대가 먼저 보낸 대화 요청이 있어요. 받은 요청에서 수락해 주세요.';
    end if;
    -- rejected / ended → 다시 요청
    update public.chat_threads
       set status = 'pending', requested_by = v_uid, updated_at = now()
     where id = v_row.id;
    return query select v_row.id, 'pending'::text;
    return;
  end if;

  insert into public.chat_threads (user_a, user_b, requested_by, status)
  values (v_a, v_b, v_uid, 'pending')
  returning id into v_row.id;

  return query select v_row.id, 'pending'::text;
end;
$$;
revoke all on function public.jtmbc_chat_request(uuid) from public;
revoke all on function public.jtmbc_chat_request(uuid) from anon;
grant execute on function public.jtmbc_chat_request(uuid) to authenticated;

-- ------------------------------------------------------------
-- 5) 메시지 전송 (accepted 방 · 참여자만 · 1~1,000자 · 도배 방지)
-- ------------------------------------------------------------
create or replace function public.jtmbc_chat_send(p_thread uuid, p_body text)
returns uuid
language plpgsql security definer set search_path = public, pg_temp
as $$
declare
  v_uid uuid := auth.uid();
  v_row public.chat_threads%rowtype;
  v_peer uuid;
  v_body text := btrim(coalesce(p_body, ''));
  v_recent int;
  v_last timestamptz;
  v_id uuid;
begin
  if v_uid is null or not public.is_chat_member() then
    raise exception '채팅은 로그인한 회원만 이용할 수 있습니다.';
  end if;

  select * into v_row from public.chat_threads t where t.id = p_thread;
  if v_row.id is null or v_uid not in (v_row.user_a, v_row.user_b) then
    raise exception '대화방을 찾을 수 없습니다.';
  end if;
  if v_row.status <> 'accepted' then
    raise exception '상대가 수락한 대화방에서만 메시지를 보낼 수 있습니다.';
  end if;

  v_peer := case when v_row.user_a = v_uid then v_row.user_b else v_row.user_a end;
  if not exists (
    select 1 from public.profiles p
     where p.id = v_peer and p.blocked = false
       and p.role in ('reader', 'idea_provider', 'pre_reporter', 'pending_reporter', 'pre_passed', 'reporter', 'admin')
  ) then
    raise exception '상대 회원과 지금은 대화할 수 없습니다.';
  end if;

  if char_length(v_body) < 1 then
    raise exception '메시지를 입력해 주세요.';
  end if;
  if char_length(v_body) > 1000 then
    raise exception '메시지는 1,000자까지 보낼 수 있습니다.';
  end if;

  -- 도배 방지: 1초에 1건, 1분에 20건
  select count(*), max(created_at) into v_recent, v_last
    from public.chat_messages m
   where m.thread_id = p_thread
     and m.sender_id = v_uid
     and m.created_at > now() - interval '60 seconds';
  if v_recent >= 20 then
    raise exception '메시지를 너무 많이 보냈어요. 잠시 뒤 다시 시도해 주세요.';
  end if;
  if v_last is not null and v_last > now() - interval '1 second' then
    raise exception '너무 빨라요. 잠시 뒤 다시 보내 주세요.';
  end if;

  insert into public.chat_messages (thread_id, sender_id, body)
  values (p_thread, v_uid, v_body)
  returning id into v_id;

  update public.chat_threads
     set last_message_at = now(), updated_at = now()
   where id = p_thread;

  insert into public.chat_reads (thread_id, user_id, last_read_at)
  values (p_thread, v_uid, now())
  on conflict (thread_id, user_id) do update set last_read_at = now();

  return v_id;
end;
$$;
revoke all on function public.jtmbc_chat_send(uuid, text) from public;
revoke all on function public.jtmbc_chat_send(uuid, text) from anon;
grant execute on function public.jtmbc_chat_send(uuid, text) to authenticated;

-- ------------------------------------------------------------
-- 6) 적용 확인 — 남은 역할 목록에 pending_reporter·pre_passed 가 들어갔는지
-- ------------------------------------------------------------
select p.proname,
       (pg_get_functiondef(p.oid) like '%pending_reporter%' and pg_get_functiondef(p.oid) like '%pre_passed%') as has_new_roles,
       has_function_privilege('anon', p.oid, 'EXECUTE') as anon_can_execute,
       has_function_privilege('authenticated', p.oid, 'EXECUTE') as auth_can_execute
  from pg_proc p
  join pg_namespace n on n.oid = p.pronamespace
 where n.nspname = 'public'
   and p.proname in (
     'is_chat_member', 'jtmbc_chat_can_read', 'jtmbc_search_chat_members',
     'jtmbc_chat_request', 'jtmbc_chat_send'
   )
 order by p.proname;

-- 채팅 관련 함수 중 새 역할이 빠진 곳이 남아 있는지 (0건이어야 정상)
select p.proname
  from pg_proc p
  join pg_namespace n on n.oid = p.pronamespace
 where n.nspname = 'public'
   and p.proname like '%chat%'
   and pg_get_functiondef(p.oid) like '%''reporter''%'
   and (pg_get_functiondef(p.oid) not like '%pending_reporter%' or pg_get_functiondef(p.oid) not like '%pre_passed%')
 order by p.proname;
