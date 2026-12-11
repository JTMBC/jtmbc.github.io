-- QA 34 · 정리 후 남은 대화방 확인 (임시 데이터가 남았는지)
select t.status,
       (select username from public.profiles where id = t.user_a) as member_a,
       (select username from public.profiles where id = t.user_b) as member_b,
       t.requested_by = t.user_a as requested_by_a,
       t.created_at, t.last_message_at
  from public.chat_threads t
 order by t.created_at;
