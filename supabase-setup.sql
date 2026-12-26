-- ============================================================
-- 초등학교 저학년 AI 놀이터 · Supabase 데이터베이스 설정
--
-- 사용법
--   1. Supabase 대시보드에서 새 프로젝트를 만듭니다.
--   2. 왼쪽 메뉴 SQL Editor에서 이 파일 전체를 붙여 넣고 Run 합니다.
--   3. Project Settings > API 에서 Project URL과 anon public 키를 복사해
--      index.html 상단의 SUPABASE_URL, SUPABASE_ANON_KEY 에 넣습니다.
--      (service_role 키는 절대 웹페이지에 넣지 마세요.)
--
-- 보안 설계
--   - 학생 실명은 받지 않고 별명만 저장합니다.
--   - 반 비밀번호와 선생님 비밀번호는 pgcrypto(bcrypt)로 해시해 저장합니다.
--     평문 비밀번호는 데이터베이스에 남지 않습니다.
--   - 모든 테이블에 RLS를 켜고 정책을 만들지 않아, anon 키로는
--     테이블을 직접 읽거나 쓸 수 없습니다.
--   - 웹페이지는 아래 security definer RPC 함수로만 접근합니다.
--     각 함수는 비밀번호를 확인한 뒤에만 데이터를 돌려줍니다.
--   - 비밀번호가 틀리면 잠깐 기다리게 해 무차별 대입을 늦춥니다.
--     그래도 6자리 숫자는 수업용 간단한 비밀번호이니,
--     중요한 계정 비밀번호와 같게 만들지 마세요.
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- 테이블 ----------
create table if not exists public.classes (
  id               uuid primary key default gen_random_uuid(),
  school           text not null check (char_length(school) between 1 and 30),
  grade            int  not null check (grade between 1 and 6),
  class_no         int  not null check (class_no between 1 and 30),
  student_code_hash text not null,   -- 반 비밀번호(학생용 6자리) 해시
  teacher_pw_hash   text not null,   -- 선생님 비밀번호(6자리) 해시
  is_open          boolean not null default true,
  created_at       timestamptz not null default now()
);

create table if not exists public.students (
  id         uuid primary key default gen_random_uuid(),
  class_id   uuid not null references public.classes(id) on delete cascade,
  nick       text not null check (char_length(nick) between 1 and 12),
  stars      int  not null default 0 check (stars >= 0),
  plays      int  not null default 0 check (plays >= 0),
  created_at timestamptz not null default now(),
  unique (class_id, nick)
);

create table if not exists public.play_logs (
  id         uuid primary key default gen_random_uuid(),
  class_id   uuid not null references public.classes(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  game_key   text not null check (char_length(game_key) between 1 and 30),
  stars      int  not null check (stars between 1 and 3),
  created_at timestamptz not null default now()
);

create table if not exists public.artworks (
  id         uuid primary key default gen_random_uuid(),
  class_id   uuid not null references public.classes(id) on delete cascade,
  student_id uuid references public.students(id) on delete set null,
  nick       text not null check (char_length(nick) between 1 and 12),
  data_url   text not null check (char_length(data_url) <= 800000),
  status     text not null default 'pending' check (status in ('pending','approved')),
  created_at timestamptz not null default now()
);

create index if not exists students_class_idx  on public.students(class_id);
create index if not exists play_logs_class_idx on public.play_logs(class_id, created_at desc);
create index if not exists artworks_class_idx  on public.artworks(class_id, status, created_at);

-- ---------- RLS: 직접 접근 차단 ----------
-- 정책을 만들지 않으므로 anon/authenticated 역할은 테이블에 접근할 수 없습니다.
-- RPC(security definer)만 소유자 권한으로 접근합니다.
alter table public.classes   enable row level security;
alter table public.students  enable row level security;
alter table public.play_logs enable row level security;
alter table public.artworks  enable row level security;

revoke all on public.classes, public.students, public.play_logs, public.artworks
  from public, anon, authenticated;

-- ---------- 내부 도우미 ----------
-- 반 하나의 화면용 스냅샷(JSON). 비밀번호 해시는 절대 포함하지 않습니다.
-- p_student_code: 학생/선생님 화면에 보여 줄 반 비밀번호 평문(호출한 쪽이 이미 아는 값)
-- p_include_pending: 선생님 화면이면 true(승인 대기 그림 포함)
create or replace function public.class_snapshot(
  p_class_id uuid,
  p_student_code text,
  p_include_pending boolean
) returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select jsonb_build_object(
    'id', c.id,
    'school', c.school,
    'grade', c.grade,
    'classNo', c.class_no::text,
    'studentCode', p_student_code,
    'open', c.is_open,
    'students', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', s.id, 'nick', s.nick, 'stars', s.stars, 'plays', s.plays
      ) order by s.stars desc, s.plays desc, s.created_at)
      from public.students s where s.class_id = c.id
    ), '[]'::jsonb),
    'artworks', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', a.id, 'nick', a.nick, 'dataUrl', a.data_url, 'status', a.status
      ) order by a.created_at)
      from public.artworks a
      where a.class_id = c.id
        and (a.status = 'approved' or p_include_pending)
    ), '[]'::jsonb)
  )
  from public.classes c
  where c.id = p_class_id;
$$;

-- 반 비밀번호로 반 찾기 (해시 비교). 못 찾으면 null.
create or replace function public.find_class_by_code(p_student_code text)
returns public.classes
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  r public.classes;
begin
  if p_student_code is null or p_student_code !~ '^\d{6}$' then
    return null;
  end if;
  -- 해시는 반마다 salt가 달라 인덱스로 찾을 수 없으므로 전체를 비교합니다.
  -- 반 개수가 수업 규모(수십 개)일 때 문제없는 방식입니다.
  select * into r
  from public.classes c
  where c.student_code_hash = crypt(p_student_code, c.student_code_hash)
  limit 1;
  return r;
end;
$$;

-- 선생님 비밀번호 확인. 맞으면 반 행, 틀리면 예외.
create or replace function public.verify_teacher(p_class_id uuid, p_teacher_pw text)
returns public.classes
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  r public.classes;
begin
  select * into r from public.classes where id = p_class_id;
  if r.id is null
     or p_teacher_pw is null
     or r.teacher_pw_hash <> crypt(p_teacher_pw, r.teacher_pw_hash) then
    perform pg_sleep(0.4);
    raise exception '선생님 비밀번호가 맞지 않아요.';
  end if;
  return r;
end;
$$;

-- 내부 도우미는 웹에서 직접 호출할 수 없게 합니다.
revoke all on function public.class_snapshot(uuid, text, boolean) from public, anon, authenticated;
revoke all on function public.find_class_by_code(text) from public, anon, authenticated;
revoke all on function public.verify_teacher(uuid, text) from public, anon, authenticated;

-- ---------- RPC: 반 만들기 (선생님) ----------
create or replace function public.create_class(
  p_school text,
  p_grade int,
  p_class_no int,
  p_teacher_pw text
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_code text;
  v_id uuid;
  v_try int := 0;
begin
  if p_school is null or char_length(trim(p_school)) = 0 then
    raise exception '학교 이름을 써 주세요.';
  end if;
  if p_teacher_pw is null or p_teacher_pw !~ '^\d{6}$' then
    raise exception '선생님 비밀번호는 숫자 6자리로 만들어 주세요.';
  end if;
  -- 겹치지 않는 학생 비밀번호 6자리 생성
  loop
    v_try := v_try + 1;
    v_code := lpad((100000 + floor(random() * 900000))::int::text, 6, '0');
    exit when public.find_class_by_code(v_code) is null;
    if v_try > 50 then
      raise exception '비밀번호를 만들지 못했어요. 잠시 뒤 다시 해 주세요.';
    end if;
  end loop;

  insert into public.classes (school, grade, class_no, student_code_hash, teacher_pw_hash)
  values (
    trim(p_school), p_grade, p_class_no,
    crypt(v_code, gen_salt('bf')),
    crypt(p_teacher_pw, gen_salt('bf'))
  )
  returning id into v_id;

  return public.class_snapshot(v_id, v_code, true);
end;
$$;

-- ---------- RPC: 학생 입장 ----------
-- 별명이 처음이면 학생을 만들고, 있으면 그 기록으로 이어서 놉니다.
create or replace function public.join_class(
  p_student_code text,
  p_nick text
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  c public.classes;
  v_student public.students;
begin
  if p_nick is null or char_length(trim(p_nick)) = 0 then
    raise exception '별명을 써 주세요.';
  end if;
  c := public.find_class_by_code(p_student_code);
  if c.id is null then
    perform pg_sleep(0.4);
    raise exception '그 비밀번호의 반을 찾을 수 없어요. 숫자를 다시 확인하거나 선생님께 물어봐요.';
  end if;
  if not c.is_open then
    raise exception '지금은 반 문이 닫혀 있어요. 선생님이 문을 열면 들어갈 수 있어요.';
  end if;

  insert into public.students (class_id, nick)
  values (c.id, trim(p_nick))
  on conflict (class_id, nick) do update set nick = excluded.nick
  returning * into v_student;

  return jsonb_build_object(
    'class', public.class_snapshot(c.id, p_student_code, false),
    'studentId', v_student.id
  );
end;
$$;

-- ---------- RPC: 반 새로고침 (명예의 전당·갤러리) ----------
create or replace function public.refresh_class(p_student_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  c public.classes;
begin
  c := public.find_class_by_code(p_student_code);
  if c.id is null then
    perform pg_sleep(0.4);
    raise exception '반을 찾을 수 없어요. 다시 들어와 주세요.';
  end if;
  return public.class_snapshot(c.id, p_student_code, false);
end;
$$;

-- ---------- RPC: 별 적립 ----------
create or replace function public.add_stars(
  p_class_id uuid,
  p_student_id uuid,
  p_student_code text,
  p_game_key text,
  p_stars int
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  c public.classes;
begin
  if p_stars is null or p_stars < 1 or p_stars > 3 then
    raise exception '별 개수가 올바르지 않아요.';
  end if;
  select * into c from public.classes where id = p_class_id;
  if c.id is null
     or p_student_code is null
     or c.student_code_hash <> crypt(p_student_code, c.student_code_hash) then
    perform pg_sleep(0.4);
    raise exception '반 비밀번호가 맞지 않아요.';
  end if;
  if not exists (select 1 from public.students
                 where id = p_student_id and class_id = p_class_id) then
    raise exception '학생 기록을 찾을 수 없어요.';
  end if;

  insert into public.play_logs (class_id, student_id, game_key, stars)
  values (p_class_id, p_student_id, p_game_key, p_stars);

  update public.students
     set stars = stars + p_stars, plays = plays + 1
   where id = p_student_id;

  return public.class_snapshot(p_class_id, p_student_code, false);
end;
$$;

-- ---------- RPC: 그림 제출 (승인 대기) ----------
create or replace function public.submit_artwork(
  p_class_id uuid,
  p_student_id uuid,
  p_student_code text,
  p_data_url text
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  c public.classes;
  v_nick text;
begin
  select * into c from public.classes where id = p_class_id;
  if c.id is null
     or p_student_code is null
     or c.student_code_hash <> crypt(p_student_code, c.student_code_hash) then
    perform pg_sleep(0.4);
    raise exception '반 비밀번호가 맞지 않아요.';
  end if;
  select nick into v_nick from public.students
   where id = p_student_id and class_id = p_class_id;
  if v_nick is null then
    raise exception '학생 기록을 찾을 수 없어요.';
  end if;
  if p_data_url is null or char_length(p_data_url) > 800000
     or p_data_url not like 'data:image/%' then
    raise exception '그림이 너무 커요.';
  end if;

  insert into public.artworks (class_id, student_id, nick, data_url, status)
  values (p_class_id, p_student_id, v_nick, p_data_url, 'pending');

  return public.class_snapshot(p_class_id, p_student_code, false);
end;
$$;

-- ---------- RPC: 선생님 방 열기 ----------
-- 학생 비밀번호와 선생님 비밀번호를 함께 확인합니다.
create or replace function public.teacher_open(
  p_student_code text,
  p_teacher_pw text
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  c public.classes;
begin
  c := public.find_class_by_code(p_student_code);
  if c.id is null then
    perform pg_sleep(0.4);
    raise exception '그 비밀번호의 반을 찾을 수 없어요.';
  end if;
  perform public.verify_teacher(c.id, p_teacher_pw);
  return public.class_snapshot(c.id, p_student_code, true);
end;
$$;

-- ---------- RPC: 선생님 관리 동작 ----------
create or replace function public.teacher_set_door(
  p_class_id uuid,
  p_teacher_pw text,
  p_student_code text,
  p_open boolean
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  perform public.verify_teacher(p_class_id, p_teacher_pw);
  update public.classes set is_open = p_open where id = p_class_id;
  return public.class_snapshot(p_class_id, p_student_code, true);
end;
$$;

create or replace function public.teacher_new_code(
  p_class_id uuid,
  p_teacher_pw text
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_code text;
  v_try int := 0;
begin
  perform public.verify_teacher(p_class_id, p_teacher_pw);
  loop
    v_try := v_try + 1;
    v_code := lpad((100000 + floor(random() * 900000))::int::text, 6, '0');
    exit when public.find_class_by_code(v_code) is null;
    if v_try > 50 then
      raise exception '비밀번호를 만들지 못했어요. 잠시 뒤 다시 해 주세요.';
    end if;
  end loop;
  update public.classes
     set student_code_hash = crypt(v_code, gen_salt('bf'))
   where id = p_class_id;
  return public.class_snapshot(p_class_id, v_code, true);
end;
$$;

create or replace function public.teacher_remove_student(
  p_class_id uuid,
  p_teacher_pw text,
  p_student_code text,
  p_student_id uuid
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  perform public.verify_teacher(p_class_id, p_teacher_pw);
  delete from public.students
   where id = p_student_id and class_id = p_class_id;
  return public.class_snapshot(p_class_id, p_student_code, true);
end;
$$;

create or replace function public.teacher_delete_class(
  p_class_id uuid,
  p_teacher_pw text
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  perform public.verify_teacher(p_class_id, p_teacher_pw);
  delete from public.classes where id = p_class_id;  -- 학생·기록·그림은 cascade 삭제
  return jsonb_build_object('deleted', true);
end;
$$;

create or replace function public.teacher_artwork(
  p_class_id uuid,
  p_teacher_pw text,
  p_student_code text,
  p_artwork_id uuid,
  p_approve boolean
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  perform public.verify_teacher(p_class_id, p_teacher_pw);
  if p_approve then
    update public.artworks set status = 'approved'
     where id = p_artwork_id and class_id = p_class_id;
  else
    delete from public.artworks
     where id = p_artwork_id and class_id = p_class_id;
  end if;
  return public.class_snapshot(p_class_id, p_student_code, true);
end;
$$;

-- ---------- RPC 실행 권한 (anon 공개 키로 호출 가능) ----------
grant execute on function public.create_class(text, int, int, text) to anon, authenticated;
grant execute on function public.join_class(text, text) to anon, authenticated;
grant execute on function public.refresh_class(text) to anon, authenticated;
grant execute on function public.add_stars(uuid, uuid, text, text, int) to anon, authenticated;
grant execute on function public.submit_artwork(uuid, uuid, text, text) to anon, authenticated;
grant execute on function public.teacher_open(text, text) to anon, authenticated;
grant execute on function public.teacher_set_door(uuid, text, text, boolean) to anon, authenticated;
grant execute on function public.teacher_new_code(uuid, text) to anon, authenticated;
grant execute on function public.teacher_remove_student(uuid, text, text, uuid) to anon, authenticated;
grant execute on function public.teacher_delete_class(uuid, text) to anon, authenticated;
grant execute on function public.teacher_artwork(uuid, text, text, uuid, boolean) to anon, authenticated;
