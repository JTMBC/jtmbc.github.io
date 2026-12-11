-- QA 34 · 임시 계정·테스트 데이터 삭제 (auth.users 삭제 → profiles·chat_threads·chat_messages·chat_reads cascade)
delete from auth.users where email like 'qa34%@jtmbc.news';
select 'QA profiles left = ' || (select count(*)::text from public.profiles where username like 'qa34%')
       || ' | threads=' || (select count(*)::text from public.chat_threads)
       || ' messages=' || (select count(*)::text from public.chat_messages)
       || ' reads=' || (select count(*)::text from public.chat_reads) as line;
