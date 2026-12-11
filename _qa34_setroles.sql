-- QA 34 · 임시 계정 역할 지정 (qa34pend=서류대기, qa34pass=예비합격자)
update public.profiles set role = 'pending_reporter' where username = 'qa34pend';
update public.profiles set role = 'pre_passed'       where username = 'qa34pass';
select username, real_name, role, blocked from public.profiles where username like 'qa34%' order by username;
