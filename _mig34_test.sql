-- JTMBC 34 · 시험본 (begin; … rollback;). 적용 전 실제 DB 검사용.
-- 34_member_chat_allow_candidates.sql 의 함수 정의를 그대로 실행하고 검사만 덧붙였다.
-- 결과는 마지막 표(ok=false = 실패).
begin;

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
-- 시험용 준비: 실제 회원 3명을 골라 이 트랜잭션 안에서만 역할을 바꾼다(rollback 으로 원복).
-- ------------------------------------------------------------
create temp table t_ids (k text primary key, uid uuid, uname text, rname text) on commit drop;
insert into t_ids
  select 'A', p.id, p.username, p.real_name
    from public.profiles p
   where p.blocked = false and p.role <> 'admin'
   order by p.username limit 1;
insert into t_ids
  select 'B', p.id, p.username, p.real_name
    from public.profiles p
   where p.blocked = false and p.role <> 'admin' and p.id <> (select uid from t_ids where k='A')
   order by p.username limit 1;
insert into t_ids
  select 'C', p.id, p.username, p.real_name
    from public.profiles p
   where p.blocked = false and p.role <> 'admin' and p.id not in (select uid from t_ids)
   order by p.username limit 1;
create temp table t_log (seq int primary key, step text, ok boolean, detail text) on commit drop;
create function pg_temp.log(p_step text, p_ok boolean, p_detail text default '') returns void language sql as $$
 insert into t_log(seq, step, ok, detail) select coalesce(max(seq),0)+1, p_step, coalesce(p_ok,false), coalesce(p_detail,'') from t_log $$;
grant select, insert on t_log to public;
create temp table t_thread (id uuid) on commit drop;
grant select on t_thread to public;

do $$
declare
  n int;
  v_def text;
  v_tid uuid;
  v_res text;
  v_row record;
  v_a uuid := (select uid from t_ids where k='A');
  v_b uuid := (select uid from t_ids where k='B');
  v_c uuid := (select uid from t_ids where k='C');
  v_au text := (select uname from t_ids where k='A');
  v_ar text := (select rname from t_ids where k='A');
  v_bu text := (select uname from t_ids where k='B');
begin
  perform pg_temp.log('T0 회원 3명 확보', v_a is not null and v_b is not null and v_c is not null, '');

  -- A = 서류대기(pending_reporter), B = 예비합격자(pre_passed), C = 일반(reader)
  update public.profiles set role = 'pending_reporter' where id = v_a;
  update public.profiles set role = 'pre_passed'       where id = v_b;
  update public.profiles set role = 'reader'           where id = v_c;
  perform pg_temp.log('T0 A=서류대기', (select role from public.profiles where id=v_a)='pending_reporter', '');
  perform pg_temp.log('T0 B=예비합격자', (select role from public.profiles where id=v_b)='pre_passed', '');

  -- T1 채팅 자격 (is_chat_member)
  perform set_config('request.jwt.claims', json_build_object('sub',v_a,'role','authenticated')::text, true);
  perform pg_temp.log('T1 서류대기 회원 채팅 자격 true', public.is_chat_member(), '');
  perform set_config('request.jwt.claims', json_build_object('sub',v_b,'role','authenticated')::text, true);
  perform pg_temp.log('T1 예비합격자 회원 채팅 자격 true', public.is_chat_member(), '');
  update public.profiles set blocked = true where id = v_a;
  perform set_config('request.jwt.claims', json_build_object('sub',v_a,'role','authenticated')::text, true);
  perform pg_temp.log('T1 서류대기라도 차단이면 false', not public.is_chat_member(), '');
  update public.profiles set blocked = false where id = v_a;

  -- T2 검색
  perform set_config('request.jwt.claims', json_build_object('sub',v_b,'role','authenticated')::text, true);
  select count(*) into n from public.jtmbc_search_chat_members(v_au);
  perform pg_temp.log('T2 예비합격자가 서류대기 회원 검색 → 1건', n=1, 'n='||n);
  select * into v_row from public.jtmbc_search_chat_members(v_au) x limit 1;
  perform pg_temp.log('T2 검색 결과 role=pending_reporter', v_row.role='pending_reporter', coalesce(v_row.role,'NULL'));
  perform set_config('request.jwt.claims', json_build_object('sub',v_c,'role','authenticated')::text, true);
  select count(*) into n from public.jtmbc_search_chat_members(v_bu);
  perform pg_temp.log('T2 일반 회원이 예비합격자 검색 → 1건', n=1, 'n='||n);
  select * into v_row from public.jtmbc_search_chat_members(v_bu) x limit 1;
  perform pg_temp.log('T2 검색 결과 role=pre_passed', v_row.role='pre_passed', coalesce(v_row.role,'NULL'));
  perform set_config('request.jwt.claims', json_build_object('sub',v_a,'role','authenticated')::text, true);
  select count(*) into n from public.jtmbc_search_chat_members(v_ar);
  perform pg_temp.log('T2 서류대기 회원이 본인 이름 검색 → 0건', n=0, 'n='||n);
  select count(*) into n from public.jtmbc_search_chat_members(left(v_bu, char_length(v_bu)-1));
  perform pg_temp.log('T2 부분 일치 → 0건(정확 일치 유지)', n=0, 'n='||n);
  update public.profiles set blocked = true where id = v_b;
  select count(*) into n from public.jtmbc_search_chat_members(v_bu);
  perform pg_temp.log('T2 차단된 예비합격자 → 0건', n=0, 'n='||n);
  update public.profiles set blocked = false where id = v_b;

  -- T3 요청 → 수락 → 대화 (서류대기 A ↔ 예비합격자 B)
  select r.thread_id into v_tid from public.jtmbc_chat_request(v_b) r;
  insert into t_thread values (v_tid);
  perform pg_temp.log('T3 서류대기→예비합격자 요청 pending', (select status from public.chat_threads where id=v_tid)='pending', '');
  perform set_config('request.jwt.claims', json_build_object('sub',v_b,'role','authenticated')::text, true);
  select count(*) into n from public.jtmbc_chat_overview();
  perform pg_temp.log('T3 예비합격자 받은 요청 목록 1건', n=1, 'n='||n);
  select public.jtmbc_chat_respond(v_tid, true) into v_res;
  perform pg_temp.log('T3 예비합격자 수락', v_res='accepted', coalesce(v_res,'NULL'));
  begin perform public.jtmbc_chat_send(v_tid, '예비합격자입니다'); perform pg_temp.log('T3 예비합격자 메시지 전송', true, '');
  exception when others then perform pg_temp.log('T3 예비합격자 메시지 전송', false, sqlerrm); end;
  perform set_config('request.jwt.claims', json_build_object('sub',v_a,'role','authenticated')::text, true);
  perform pg_temp.log('T3 서류대기 회원 열람 자격 true', public.jtmbc_chat_can_read(v_tid), '');
  begin perform public.jtmbc_chat_send(v_tid, '서류대기 회원입니다'); perform pg_temp.log('T3 서류대기 회원 메시지 전송', true, '');
  exception when others then perform pg_temp.log('T3 서류대기 회원 메시지 전송', false, sqlerrm); end;
  select count(*) into n from public.chat_messages where thread_id = v_tid;
  perform pg_temp.log('T3 메시지 2건', n=2, 'n='||n);

  -- T4 차단되면 대화 불가(종전 규칙 유지)
  update public.profiles set blocked = true where id = v_b;
  begin perform public.jtmbc_chat_send(v_tid, '차단된 상대에게'); perform pg_temp.log('T4 차단 상대 전송 차단', false, '예외 없음');
  exception when others then perform pg_temp.log('T4 차단 상대 전송 차단', true, sqlerrm); end;
  update public.profiles set blocked = false where id = v_b;
  update public.profiles set blocked = true where id = v_a;
  perform pg_temp.log('T4 서류대기라도 차단이면 수락 불가', not public.is_chat_member(), '');
  update public.profiles set blocked = false where id = v_a;

  -- T5 정의·권한 유지
  select count(*) into n from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace
   where ns.nspname='public'
     and p.proname in ('is_chat_member','jtmbc_chat_can_read','jtmbc_search_chat_members','jtmbc_chat_request','jtmbc_chat_send')
     and pg_get_functiondef(p.oid) like '%pending_reporter%'
     and pg_get_functiondef(p.oid) like '%pre_passed%';
  perform pg_temp.log('T5 함수 5개에 새 역할 반영', n=5, 'n='||n);
  select count(*) into n from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace
   where ns.nspname='public'
     and p.proname in ('is_chat_member','jtmbc_chat_can_read','jtmbc_search_chat_members','jtmbc_chat_request','jtmbc_chat_send')
     and p.prosecdef and p.proconfig::text like '%search_path=public, pg_temp%';
  perform pg_temp.log('T5 SECURITY DEFINER·search_path 유지', n=5, 'n='||n);
  select count(*) into n from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace
   where ns.nspname='public'
     and p.proname in ('is_chat_member','jtmbc_chat_can_read','jtmbc_search_chat_members','jtmbc_chat_request','jtmbc_chat_send')
     and has_function_privilege('anon', p.oid, 'EXECUTE');
  perform pg_temp.log('T5 anon 실행 함수 0', n=0, 'n='||n);
  select count(*) into n from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace
   where ns.nspname='public'
     and p.proname in ('is_chat_member','jtmbc_chat_can_read','jtmbc_search_chat_members','jtmbc_chat_request','jtmbc_chat_send')
     and has_function_privilege('authenticated', p.oid, 'EXECUTE');
  perform pg_temp.log('T5 authenticated 실행 함수 5', n=5, 'n='||n);
  select pg_get_function_result('public.jtmbc_search_chat_members(text)'::regprocedure) into v_def;
  perform pg_temp.log('T5 검색 반환 컬럼 그대로', v_def='TABLE(user_id uuid, username text, full_name text, role text)', v_def);
  select count(*) into n from pg_policies where schemaname='public' and tablename in ('chat_threads','chat_messages','chat_reads') and cmd in ('INSERT','UPDATE','DELETE','ALL');
  perform pg_temp.log('T5 쓰기 정책 0', n=0, 'n='||n);
end $$;

-- T6 RLS: 서류대기 회원이 authenticated 역할로 방·메시지를 읽을 수 있는지
select set_config('request.jwt.claims', json_build_object('sub',(select uid from t_ids where k='A'),'role','authenticated')::text, true);
set local role authenticated;
do $$ declare n int; v_tid uuid := (select id from t_thread limit 1); begin
  select count(*) into n from public.chat_threads where id = v_tid;
  perform pg_temp.log('T6 서류대기 회원 방 열람 1건', n=1, 'n='||n);
  select count(*) into n from public.chat_messages where thread_id = v_tid;
  perform pg_temp.log('T6 서류대기 회원 메시지 열람', n>=2, 'n='||n);
  begin update public.chat_threads set status='ended'; perform pg_temp.log('T6 직접 UPDATE 거부', false, '허용');
  exception when insufficient_privilege then perform pg_temp.log('T6 직접 UPDATE 거부', true, 'insufficient_privilege'); end;
end $$;
reset role;

select seq, step, ok, detail from t_log
union all
select 9999, 'TOTAL', (select bool_and(ok) from t_log),
       (select count(*)::text||' checks / '||count(*) filter (where not ok)::text||' failed' from t_log)
order by seq;

rollback;
