-- QA 34 · 적용 전/후 상태 확인 (읽기 전용)
select 'ROLE ' || role || ' = ' || count(*)::text as line
  from public.profiles group by role
union all
select 'QA ' || username || ' = ' || role || case when blocked then ' (blocked)' else '' end
  from public.profiles where username like 'qa34%'
union all
select 'CHAT threads=' || (select count(*)::text from public.chat_threads)
       || ' messages=' || (select count(*)::text from public.chat_messages)
       || ' reads=' || (select count(*)::text from public.chat_reads)
order by line;
