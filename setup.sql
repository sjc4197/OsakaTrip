-- 오사카 여행 일정 : 공유 저장 + 채팅용 테이블·함수. Supabase 대시보드 > SQL Editor 에서 통째로 실행하세요.
-- 다시 실행해도 이미 들어 있는 일정·채팅·비밀번호는 그대로입니다.
--
-- 실행한 뒤, 편집 비밀번호를 SQL Editor 에서 따로 정합니다 (이 파일에는 적지 마세요 — 저장소가 공개입니다).
--   select trip_set_password('원하는 비밀번호');
-- 비밀번호를 바꿀 때도 같은 줄을 다시 실행하면 됩니다.

create extension if not exists pgcrypto with schema extensions;

-- 일정(날짜별 d1~d9)과 장소(places)를 한 줄씩 통째로 저장
create table if not exists public.trip_data (
  key        text primary key,
  value      jsonb not null,
  updated_at timestamptz not null default now()
);
alter table public.trip_data enable row level security;
drop policy if exists "trip_data read" on public.trip_data;
create policy "trip_data read" on public.trip_data for select using (true);
-- 쓰기 정책은 없습니다. 저장은 아래 trip_save 함수(비밀번호 확인)로만 됩니다.
revoke insert, update, delete, truncate on public.trip_data from anon, authenticated;

-- 편집 비밀번호 (bcrypt 해시만 보관, 밖에서는 읽을 수 없음)
create table if not exists public.trip_secret (
  id   int primary key default 1 check (id = 1),
  hash text not null
);
alter table public.trip_secret enable row level security;
revoke all on public.trip_secret from anon, authenticated;

create or replace function public.trip_check(pw text) returns boolean
language sql stable security definer set search_path = public, extensions as $fn$
  select exists (select 1 from public.trip_secret where hash = crypt(pw, hash));
$fn$;

-- 채팅 : 잠금을 푼 사람만 아래 함수로 읽고 씁니다 (표를 직접 읽을 수는 없음)
-- kind = msg : 사람이 쓴 글 / sys : 일정·장소가 바뀌면 자동으로 남는 공지 (body = 바뀐 항목 d2, places …)
create table if not exists public.trip_chat (
  id   bigint generated always as identity primary key,
  kind text not null default 'msg' check (kind in ('msg', 'sys')),
  who  text not null default '',
  body text not null,
  at   timestamptz not null default now()
);
alter table public.trip_chat enable row level security;
revoke all on public.trip_chat from anon, authenticated;

-- items = {"d2":[...], "places":[...]} 처럼 바뀐 것만 한 번에 저장. 비밀번호가 틀리면 false
-- 내용이 실제로 달라진 항목은 채팅에 공지를 남깁니다 (같은 사람·같은 항목은 10분에 한 번만). nick = 고친 사람 이름
drop function if exists public.trip_save(text, jsonb);
create or replace function public.trip_save(pw text, items jsonb, nick text default null) returns boolean
language plpgsql security definer set search_path = public, extensions as $fn$
declare
  k   text;
  v   jsonb;
  old jsonb;
  w   text := left(btrim(coalesce(nick, '')), 20);
begin
  if not public.trip_check(pw) then
    return false;
  end if;
  if items is null or jsonb_typeof(items) <> 'object' then
    raise exception 'items must be an object';
  end if;
  for k, v in select * from jsonb_each(items) loop
    if k !~ '^(d[1-9]|places)$' or jsonb_typeof(v) <> 'array' then
      raise exception 'bad item: %', k;
    end if;
    old := (select d.value from public.trip_data d where d.key = k);
    insert into public.trip_data (key, value, updated_at) values (k, v, now())
    on conflict (key) do update set value = excluded.value, updated_at = now();
    if old is distinct from v and not exists (
      select 1 from public.trip_chat c
      where c.kind = 'sys' and c.who = w and c.body = k and c.at > now() - interval '10 minutes'
    ) then
      insert into public.trip_chat (kind, who, body) values ('sys', w, k);
    end if;
  end loop;
  return true;
end
$fn$;

-- 채팅 읽기 : after_id 보다 뒤에 올라온 글 (처음에는 최근 200개). 비밀번호가 틀리면 null
create or replace function public.trip_chat_list(pw text, after_id bigint default 0) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $fn$
begin
  if not public.trip_check(pw) then
    return null;
  end if;
  return (
    select coalesce(jsonb_agg(to_jsonb(t) order by t.id), '[]'::jsonb)
    from (
      select c.id, c.kind, c.who, c.body, c.at from public.trip_chat c
      where c.id > coalesce(after_id, 0) order by c.id desc limit 200
    ) t
  );
end
$fn$;

-- 채팅 쓰기 : 이름 1~20자, 글 1~500자. 올라간 글 번호를 돌려주고, 비밀번호가 틀리면 null
create or replace function public.trip_chat_send(pw text, nick text, msg text) returns bigint
language plpgsql security definer set search_path = public, extensions as $fn$
declare
  w   text := btrim(coalesce(nick, ''));
  b   text := btrim(coalesce(msg, ''));
  nid bigint;
begin
  if not public.trip_check(pw) then
    return null;
  end if;
  if length(w) < 1 or length(w) > 20 or length(b) < 1 or length(b) > 500 then
    raise exception 'bad message';
  end if;
  insert into public.trip_chat (kind, who, body) values ('msg', w, b) returning id into nid;
  return nid;
end
$fn$;

-- 비밀번호 정하기·바꾸기 : SQL Editor 에서만 실행됩니다 (페이지에서는 호출 불가)
create or replace function public.trip_set_password(new_pw text) returns void
language plpgsql security definer set search_path = public, extensions as $fn$
begin
  if new_pw is null or length(new_pw) < 4 then
    raise exception 'password must be at least 4 characters';
  end if;
  insert into public.trip_secret (id, hash) values (1, crypt(new_pw, gen_salt('bf', 10)))
  on conflict (id) do update set hash = excluded.hash;
end
$fn$;

revoke execute on function public.trip_set_password(text) from public, anon, authenticated;
revoke execute on function public.trip_check(text), public.trip_save(text, jsonb, text),
  public.trip_chat_list(text, bigint), public.trip_chat_send(text, text, text) from public;
grant execute on function public.trip_check(text), public.trip_save(text, jsonb, text),
  public.trip_chat_list(text, bigint), public.trip_chat_send(text, text, text) to anon, authenticated;

-- 지금까지의 일정·장소 (trip-data.js v1796880854143 기준)
insert into public.trip_data (key, value) values
  ('d1', $j$[{"b":"✈ ARRIVAL","c":"15:00 ~ 17:40","ev":[{"id":"d1-0","t":"15:00","k":"move","m":true,"h":"고베공항 도착 · 입국 수속 · 수하물","tg":"핵심","ps":["p1-0"],"ds":"15:00~15:45. 고베공항은 작아서 수속이 빠른 편. 4명 수하물까지 45분이면 충분합니다.","nt":"Visit Japan Web QR을 미리 띄워두면 줄이 짧아집니다.","w":false},{"id":"d1-1","t":"15:45","k":"move","m":false,"h":"포트라이너 고베공항역으로 이동","tg":"이동","ps":["p1-0"],"ds":"15:45~16:10. 터미널에서 연결 통로로 바로 이어집니다. IC카드 충전은 여기서.","nt":"","w":false},{"id":"d1-2","t":"16:10","k":"move","m":false,"h":"포트라이너로 산노미야역 이동","tg":"포트라이너","ps":["p1-1"],"ds":"16:10~16:30. 약 18분. 바다 위를 달리는 무인 전철이라 앞자리가 명당.","nt":"","w":false},{"id":"d1-3","t":"16:30","k":"move","m":false,"h":"한신 산노미야역으로 환승","tg":"환승","ps":["p1-1"],"ds":"16:30~16:50. 포트라이너 산노미야에서 한신 고베산노미야역까지 도보 5분 안팎.","nt":"**나라행 쾌속급행**을 타면 오사카난바를 지나 **긴테쓰 닛폰바시**까지 환승 없이 갑니다. 숙소에서 더 가까운 역이니 이걸 노리세요.","w":false},{"id":"d1-4","t":"16:50","k":"move","m":false,"h":"한신 난바선으로 오사카 이동","tg":"한신 전철","ps":["p1-2"],"ds":"16:50~17:40. 약 45~50분. 오사카난바 또는 긴테쓰 닛폰바시 하차.","nt":"","w":false}]},{"b":"🏠 CHECK-IN","c":"17:40 ~ 18:10","ev":[{"id":"d1-5","t":"17:40","k":"stay","m":false,"h":"은혜네 하우스 이동 · 체크인","tg":"숙소","ps":["p1-3"],"ds":"17:40~18:10. 은혜네 하우스 도착. 닛폰바시역에서 도보 약 10분, 난바역이면 15~20분.","nt":"캐리어 4개 끌고 걷기엔 좀 멉니다. 난바에서 내렸다면 **택시 한 대(약 5분)**가 편합니다. 입구 출입 방법은 은혜에게 미리 확인.","w":true}]},{"b":"🌃 DOTONBORI","c":"18:10 ~ 21:30","ev":[{"id":"d1-6","t":"18:10","k":"food","m":false,"h":"저녁 식사","tg":"식사","ps":[],"ds":"18:10~19:10. 숙소에서 도톤보리까지 도보 15분. 오코노미야키 · 쿠시카츠 · 타코야키 중 하나.","nt":"목요일 저녁이라도 도톤보리 유명 집은 대기 30분 이상. 4명이라 **자리 넓은 곳**을 먼저 고르는 게 빠릅니다.","w":false},{"id":"d1-7","t":"19:10","k":"see","m":false,"h":"도톤보리 운하 · 글리코상 사진","tg":"관광","ps":["p1-4"],"ds":"19:10~20:00. 에비스바시 위가 포토 포인트. 운하 따라 한 바퀴 돌며 네온 구경.","nt":"","w":false},{"id":"d1-8","t":"20:00","k":"shop","m":false,"h":"신사이바시 상점가 · 돈키호테","tg":"쇼핑","ps":["p1-5"],"ds":"20:00~21:00. 돈키호테 도톤보리점은 심야 영업. 첫날은 눈으로 찜만 하고 무거운 건 4일차에.","nt":"","w":false},{"id":"d1-9","t":"21:00","k":"stay","m":false,"h":"편의점 들러 숙소 복귀","tg":"숙소","ps":["p1-7"],"ds":"21:00~21:30. 내일 아침용 먹거리와 물 사두기.","nt":"내일은 **08:00 기상**. 교토를 하루 종일 도는 날이라 오늘은 일찍 자는 게 맞습니다.","w":true}]}]$j$::jsonb),
  ('d2', $j$[{"b":"🌅 MORNING","c":"08:00 ~ 10:45 · 후시미 이나리","ev":[{"id":"d2-0","t":"08:00","k":"stay","m":false,"h":"기상 · 준비","tg":"휴식","ps":["p2-0"],"ds":"08:00~08:30. 오늘이 이번 여행에서 제일 긴 날. 4명 화장실 순서 미리 정해두기.","nt":"아침은 전날 사둔 편의점 음식으로 준비하면서 해결. 점심은 11:30 이후 산넨자카에서.","w":false},{"id":"d2-1","t":"08:30","k":"move","m":false,"h":"오사카 난바 → 후시미 이나리 신사 이동","tg":"전철","ps":["p2-1"],"ds":"08:30~09:45. 숙소에서 사카이스지선 닛폰바시역까지 도보 10분 → 기타하마 환승 → 게이한 전철 후시미이나리역 → 신사까지 도보 5분.","nt":"난바역까지 걸어가지 않고 **닛폰바시역**에서 타는 게 숙소에서 더 가깝습니다. 환승은 기타하마 한 번.","w":false},{"id":"d2-2","t":"09:45","k":"see","m":true,"h":"후시미 이나리 신사 · 도리이 길 사진","tg":"MAIN","ps":["p2-2"],"ds":"09:45~10:45. 본전 참배 후 센본도리이 길에서 사진 촬영. 산 정상은 올라가지 않습니다.","nt":"도리이 입구 쪽은 사람이 많아요. 조금만 더 올라가면 한산한 구간이 나옵니다. **10:45에는 내려오기.**","w":true}]},{"b":"🚶 HIGASHIYAMA","c":"10:45 ~ 14:30","ev":[{"id":"d2-3","t":"10:45","k":"move","m":false,"h":"게이한 전철로 기온시조역 → 산넨자카 방향","tg":"게이한 · 도보","ps":["p2-3"],"ds":"10:45~11:30. 후시미이나리역에서 게이한 기온시조역까지 약 10분 → 야사카 신사 앞을 지나 산넨자카 방향으로 도보 약 20분.","nt":"","w":false},{"id":"d2-4","t":"11:30","k":"see","m":false,"h":"산넨자카 · 니넨자카 · 야사카의 탑 · 점심","tg":"관광 · 식사","ps":["p2-5"],"ds":"11:30~13:00. 돌계단 골목과 야사카의 탑(호칸지 오층탑) 골목 사진. 점심은 이 주변에서 소바 · 유도후 · 돈부리 등.","nt":"야사카의 탑은 **야사카도리 언덕 아래**에서 올려다보는 각도가 대표 컷입니다. 점심 시간대 식당은 대기가 있으니 4명 자리 먼저 확보.","w":false},{"id":"d2-5","t":"13:00","k":"see","m":true,"h":"청수사 관람","tg":"MAIN","ps":["p2-6"],"ds":"13:00~14:30. 산넨자카 끝에서 바로 올라갑니다. 본당 무대에서 교토 시내 전망, 오토와 폭포까지.","nt":"낮 시간이라 1월 폐장 시간은 걱정하지 않아도 됩니다. 다만 **14:30에는 출발**해야 금각사 마감 전에 도착합니다.","w":false}]},{"b":"🏛 KINKAKU-JI","c":"14:30 ~ 16:40","ev":[{"id":"d2-6","t":"14:30","k":"move","m":false,"h":"버스 또는 택시로 금각사 이동","tg":"버스 / 택시","ps":["p2-7"],"ds":"14:30~15:40. 청수사에서 교토 시내를 가로지르는 구간이라 시내버스는 정체 변수가 큽니다.","nt":"4명이면 **택시 한 대(약 30~40분)**가 버스 요금 합계와 큰 차이 없고 훨씬 확실합니다. 고조자카 아래 큰길에서 잡기.","w":true},{"id":"d2-7","t":"15:40","k":"see","m":true,"h":"금각사 관람","tg":"MAIN","ps":["p2-7"],"ds":"15:40~16:40. 연못 건너 금각 정면이 대표 컷. 순로를 따라 한 바퀴.","nt":"공식 운영 **09:00~17:00**. 오늘 일정에서 제일 빡빡한 구간입니다. 이동이 늦어져도 **16:30 전에는 입장**해야 합니다.","w":true}]},{"b":"🌙 EVENING","c":"16:40 ~","ev":[{"id":"d2-8","t":"16:40","k":"move","m":false,"h":"오사카 난바로 복귀","tg":"버스 · 전철","ps":["p2-8"],"ds":"16:40~18:00. 시내버스(12 · 59번) 또는 택시로 기온시조역 → 게이한 특급 → 기타하마 → 사카이스지선 닛폰바시.","nt":"퇴근 시간대라 금각사 앞 버스가 붐빕니다. 숙소로 바로 갈 거면 난바보다 **닛폰바시역**에서 내리는 게 가깝습니다.","w":false},{"id":"d2-umxh4egu9","t":"17:00","k":"see","m":false,"h":"나니와노유 온천","tg":"관광","ps":["umxh4egub0"],"ds":"숙소에서 버스 or 택시타고 이동","nt":"","w":false},{"id":"d2-9","t":"18:00","k":"food","m":false,"h":"저녁 식사 · 자유 시간","tg":"야간","ps":["umxh363b91","umxh363bd2"],"ds":"18:00 이후. 난바 · 닛폰바시 근처에서 저녁 먹고 각자 자유롭게.","nt":"종일 걸은 날입니다. 내일도 **08:00 기상**이니 무리하지 말기.","w":false}]}]$j$::jsonb),
  ('d3', $j$[{"b":"🌅 MORNING","c":"08:00 ~ 09:35","ev":[{"id":"d3-0","t":"08:00","k":"stay","m":false,"h":"기상 · 아침 식사","tg":"휴식","ps":["p3-0"],"ds":"08:00~08:30. 어제와 같은 시간 기상. 숙소에서 간단히.","nt":"","w":false},{"id":"d3-1","t":"08:30","k":"move","m":false,"h":"긴테쓰 닛폰바시역으로 이동","tg":"도보","ps":["p3-1"],"ds":"08:30~08:50. 숙소에서 도보 10분. 난바까지 갈 필요 없이 여기서 나라행을 바로 탑니다.","nt":"","w":false},{"id":"d3-2","t":"08:50","k":"move","m":false,"h":"긴테쓰 전철로 나라 이동","tg":"긴테쓰 나라선","ps":["p3-2"],"ds":"08:50~09:35. 쾌속급행 약 40분. 긴테쓰 나라역 하차.","nt":"JR 나라역보다 **긴테쓰 나라역**이 사슴공원에 훨씬 가깝습니다. 토요일이라 좌석은 기대하지 말 것.","w":false}]},{"b":"🦌 NARA","c":"09:35 ~ 14:15","ev":[{"id":"d3-3","t":"09:35","k":"move","m":false,"h":"나라공원 방향으로 도보","tg":"도보","ps":["p3-3"],"ds":"09:35~10:00. 역에서 공원 입구까지 도보 10분. 가는 길에 사슴 센베이 구입.","nt":"","w":false},{"id":"d3-4","t":"10:00","k":"see","m":true,"h":"나라공원 사슴 구경 · 사진","tg":"MAIN","ps":["p3-3"],"ds":"10:00~11:00. 인사하는 사슴과 사진 찍기. 센베이는 한 번에 다 꺼내지 말 것.","nt":"사슴이 종이 · 지도 · 가방 끈을 뜯습니다. **주머니에 든 것 전부 조심.**","w":true},{"id":"d3-5","t":"11:00","k":"see","m":true,"h":"도다이지 대불전","tg":"MAIN","ps":["p3-4"],"ds":"11:00~12:00. 세계 최대급 목조 건물과 15m 대불. 기둥 구멍 통과는 줄이 길면 패스.","nt":"11~3월 대불전 **08:00~17:00**. 공원 쪽에서 남대문(난다이몬) 통과해 입장.","w":false},{"id":"d3-6","t":"12:00","k":"see","m":false,"h":"주변 산책 · 식당으로 이동","tg":"관광","ps":[],"ds":"12:00~12:30. 다른 사찰은 넣지 않습니다. 역 방향으로 천천히 내려오며 식당 찾기.","nt":"","w":false},{"id":"d3-7","t":"12:30","k":"food","m":false,"h":"나라에서 점심","tg":"식사","ps":["p3-5"],"ds":"12:30~13:30. 가키노하즈시(감잎초밥), 나라 현지 정식. 히가시무키 상점가 쪽에 식당 많음.","nt":"","w":false},{"id":"d3-8","t":"13:30","k":"move","m":false,"h":"긴테쓰 나라역 → 오사카 복귀","tg":"긴테쓰","ps":["p3-6"],"ds":"13:30~14:15. 역으로 이동 후 쾌속급행 탑승. 긴테쓰 닛폰바시 하차.","nt":"","w":false}]},{"b":"🎮 DENDEN TOWN","c":"14:15 ~ 21:00","ev":[{"id":"d3-9","t":"14:15","k":"stay","m":false,"h":"숙소에서 잠시 휴식","tg":"휴식","ps":["p3-7"],"ds":"14:15~14:45. 닛폰바시 도착 후 숙소에 들러 짐 내려놓고 30분 휴식. 덴덴타운이 숙소 바로 아래라 가능합니다.","nt":"","w":false},{"id":"d3-10","t":"14:45","k":"shop","m":true,"h":"덴덴타운 — 게임 · 애니 · 전자제품","tg":"MAIN","ps":["p3-8"],"ds":"14:45~16:45. 숙소에서 도보 10분. 닛폰바시 3~5초메 사카이스지 양쪽으로 매장 밀집. 4명이면 흩어졌다 모이는 시간 정해두기.","nt":"레트로 게임 · 피규어 · 중고 전자는 **슈퍼 포테이토 · 라신반 · 소프맵** 쪽. 면세는 여권 필수.","w":false},{"id":"d3-11","t":"16:45","k":"shop","m":false,"h":"닛폰바시 주변 쇼핑","tg":"쇼핑","ps":[],"ds":"16:45~17:30. 오타로드 쪽까지. 무거운 건 숙소가 가까우니 한 번 갖다 놓고 다시 나와도 됨.","nt":"","w":false},{"id":"d3-12","t":"17:30","k":"food","m":false,"h":"저녁 식사","tg":"식사","ps":[],"ds":"17:30~19:00. 닛폰바시 · 난바 사이. 야키니쿠나 이자카야로 느긋하게.","nt":"","w":false},{"id":"d3-13","t":"19:00","k":"see","m":false,"h":"도톤보리 또는 신사이바시 자유 시간","tg":"야간","ps":["p3-9"],"ds":"19:00~20:30. 첫날 못 간 곳이나 못 산 것 정리. 토요일 밤이라 사람은 제일 많습니다.","nt":"","w":false},{"id":"d3-14","t":"20:30","k":"stay","m":false,"h":"숙소 복귀","tg":"숙소","ps":["p3-10"],"ds":"20:30~21:00. 내일은 08:30 기상. 오사카 시내만 도는 날이라 여유 있음.","nt":"","w":false}]}]$j$::jsonb),
  ('d4', $j$[{"b":"🏯 OSAKA CASTLE","c":"08:30 ~ 11:30","ev":[{"id":"d4-0","t":"08:30","k":"stay","m":false,"h":"기상 · 아침 식사","tg":"휴식","ps":["p4-0"],"ds":"08:30~09:00. 구로몬에서 점심 많이 먹을 예정이니 아침은 가볍게.","nt":"","w":false},{"id":"d4-1","t":"09:00","k":"move","m":false,"h":"오사카성 공원으로 이동","tg":"다니마치선","ps":["p4-1"],"ds":"09:00~09:40. 숙소에서 다니마치9초메역 도보 8분 → 다니마치선 2정거장 → 다니마치4초메역 → 공원까지 도보 15분.","nt":"","w":false},{"id":"d4-2","t":"09:40","k":"see","m":true,"h":"오사카성 공원 산책 · 천수각 관람 (선택)","tg":"MAIN","ps":["p4-2"],"ds":"09:40~11:30. 해자와 석벽 따라 한 바퀴. 천수각 내부는 전망대 가는 줄이 길면 생략해도 됩니다.","nt":"천수각 입장은 09:00~17:00. 일요일 오전이라 **10시 전 입장**이면 줄이 짧습니다. 생략하면 공원에서 사진만 찍고 여유롭게.","w":false}]},{"b":"🍢 KUROMON","c":"11:30 ~ 13:15","ev":[{"id":"d4-3","t":"11:30","k":"move","m":false,"h":"구로몬 시장으로 이동","tg":"다니마치선","ps":["p4-3"],"ds":"11:30~12:00. 다니마치4초메 → 다니마치9초메 → 도보. 구로몬 시장은 숙소에서도 도보 10분.","nt":"","w":false},{"id":"d4-4","t":"12:00","k":"food","m":false,"h":"구로몬 시장 — 점심 · 먹거리 투어","tg":"식사","ps":["p4-3"],"ds":"12:00~13:15. 참치 · 성게 · 와규 꼬치 · 과일. 한 집에서 배 채우지 말고 조금씩 여러 집.","nt":"현금 쓰는 가게가 아직 많습니다. 1인 **3,000~5,000엔** 현금 준비.","w":false}]},{"b":"🛍 SHINSAIBASHI","c":"13:15 ~ 17:00","ev":[{"id":"d4-5","t":"13:15","k":"move","m":false,"h":"신사이바시로 이동","tg":"도보","ps":["p4-4"],"ds":"13:15~13:45. 구로몬에서 도톤보리 거쳐 신사이바시스지까지 도보 20분.","nt":"","w":false},{"id":"d4-6","t":"13:45","k":"shop","m":false,"h":"신사이바시 상점가 · 아메리카무라 쇼핑","tg":"쇼핑","ps":["p4-4"],"ds":"13:45~16:30. 상점가 아케이드 → 다이마루 → 아메리카무라 빈티지. 마지막 쇼핑날이니 여기서 본격적으로.","nt":"**면세는 한 매장 5,000엔 이상**부터. 여권 꼭 지참. 돈키호테도 오늘 몰아서.","w":true},{"id":"d4-7","t":"16:30","k":"dessert","m":false,"h":"카페에서 휴식","tg":"휴식","ps":[],"ds":"16:30~17:00. 쇼핑백 정리하고 우메다 갈지 난바에 남을지 여기서 결정.","nt":"","w":false}]},{"b":"🌆 UMEDA","c":"17:00 ~ 21:30","ev":[{"id":"d4-8","t":"17:00","k":"move","m":false,"h":"우메다로 이동","tg":"미도스지선","ps":["p4-6"],"ds":"17:00~17:40. 신사이바시역 → 우메다역 약 8분. 역이 거대하니 출구 찾는 시간까지 포함.","nt":"","w":false},{"id":"d4-9","t":"17:40","k":"food","m":false,"h":"우메다 쇼핑몰 · 저녁 식사","tg":"식사","ps":["p4-6"],"ds":"17:40~19:00. 그랑 프론트 · 루쿠아 · 한큐 백화점 식당가. 일요일 저녁 대기 감안해 일찍.","nt":"","w":false},{"id":"d4-10","t":"19:00","k":"see","m":false,"h":"우메다 스카이빌딩 야경 (선택)","tg":"야간","ps":["p4-7"],"ds":"19:00~20:00. 공중정원 전망대. 우메다역에서 도보 10분, 지하 통로로 연결.","nt":"야경이 안 끌리면 **난바에서 저녁과 쇼핑을 더** 즐겨도 됩니다. 4곳 다 갈 필요 없는 날.","w":false},{"id":"d4-11","t":"20:00","k":"move","m":false,"h":"숙소로 복귀","tg":"다니마치선","ps":["p4-8"],"ds":"20:00~20:40. 히가시우메다역 → 다니마치선 → 다니마치9초메역 → 도보 8분. 환승 없이 한 번에.","nt":"","w":false},{"id":"d4-12","t":"20:40","k":"stay","m":false,"h":"귀국 짐 정리 · 마지막 쇼핑","tg":"숙소","ps":["p4-8"],"ds":"20:40~21:30. 4명 캐리어 무게 분배. 부족한 건 숙소 앞 편의점에서.","nt":"내일 **07:30 기상 · 09:00 출발**. 오늘 밤에 짐을 다 싸야 아침이 편합니다.","w":true}]}]$j$::jsonb),
  ('d5', $j$[{"b":"🌅 LAST MORNING","c":"07:30 ~ 09:20","ev":[{"id":"d5-0","t":"07:30","k":"stay","m":false,"h":"기상","tg":"휴식","ps":["p5-0"],"ds":"07:30~08:00. 짐은 어제 다 쌌으니 여권 · 지갑 · 충전기 위치만 확인.","nt":"","w":false},{"id":"d5-1","t":"08:00","k":"food","m":false,"h":"아침 식사","tg":"식사","ps":["p5-0"],"ds":"08:00~08:30. 숙소에서 간단히. 남은 엔화 동전은 편의점에서 털기.","nt":"","w":false},{"id":"d5-2","t":"08:30","k":"stay","m":false,"h":"체크아웃 · 짐 최종 확인","tg":"숙소","ps":["p5-0"],"ds":"08:30~09:00. 은혜네 집이니 쓰레기 분리 · 이불 정리 · 열쇠 반납까지 깔끔하게.","nt":"여권 · 항공권 · 면세 서류 **3종 최종 점검.** 냉장고와 콘센트 주변 한 번 더.","w":true},{"id":"d5-3","t":"09:00","k":"move","m":false,"h":"난카이 난바역으로 이동","tg":"택시 / 도보","ps":["p5-1"],"ds":"09:00~09:20. 캐리어 4개면 택시(약 5분)가 정답. 도보는 20분 이상.","nt":"","w":false}]},{"b":"✈ DEPARTURE","c":"09:20 ~ 13:00","ev":[{"id":"d5-4","t":"09:20","k":"move","m":false,"h":"난카이 전철로 간사이공항 이동","tg":"난카이","ps":["p5-2"],"ds":"09:20~10:10. 공항급행 약 45분.","nt":"","w":false},{"id":"d5-5","t":"10:10","k":"move","m":false,"h":"항공사 카운터 확인 · 체크인 준비","tg":"공항","ps":["p5-2"],"ds":"10:10~10:30. 터미널 1 또는 2 확인. LCC면 터미널 2일 수 있으니 항공권 다시 보기.","nt":"","w":false},{"id":"d5-6","t":"10:30","k":"move","m":true,"h":"수하물 위탁 · 보안 검색 · 출국 심사","tg":"핵심","ps":["p5-2"],"ds":"10:30~11:30. 면세 반출 확인이 있으면 수하물 부치기 전에 세관 먼저.","nt":"","w":false},{"id":"d5-7","t":"11:30","k":"food","m":false,"h":"면세점 · 간단한 식사","tg":"식사","ps":["p5-2"],"ds":"11:30~12:15. 기내식 없는 항공편이면 여기서 먹기. 남은 엔화 마무리.","nt":"","w":false},{"id":"d5-8","t":"12:15","k":"move","m":false,"h":"탑승구 이동 · 탑승 준비","tg":"이동","ps":["p5-2"],"ds":"12:15~13:00. 간사이공항은 탑승구까지 셔틀을 타야 하는 경우가 있으니 12:30 전에 게이트 앞 도착.","nt":"","w":false},{"id":"d5-9","t":"13:00","k":"move","m":true,"h":"간사이 국제공항 출발 · 귀국","tg":"END","ps":["p5-2"],"ds":"お疲れさま。 4박 5일 끝. 다음 여행에서 또.","nt":"","w":false}]}]$j$::jsonb),
  ('places', $j$[{"id":"p1-0","d":1,"n":"고베공항","q":"神戸空港","lat":34.6327,"lng":135.2239,"ic":"✈"},{"id":"p1-1","d":1,"n":"산노미야역 (환승)","q":"阪神 神戸三宮駅","lat":34.6947,"lng":135.195,"ic":"🔁"},{"id":"p1-2","d":1,"n":"긴테쓰 닛폰바시역","q":"近鉄日本橋駅","lat":34.6663,"lng":135.5062,"ic":"🚃"},{"id":"p1-3","d":1,"n":"은혜네 하우스 (체크인)","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🏠"},{"id":"p1-4","d":1,"n":"도톤보리 · 글리코상","q":"道頓堀 グリコサイン","lat":34.6687,"lng":135.5013,"ic":"📸"},{"id":"p1-5","d":1,"n":"신사이바시스지 상점가","q":"心斎橋筋商店街","lat":34.6725,"lng":135.501,"ic":"🛍"},{"id":"p1-6","d":1,"n":"돈키호테 도톤보리점","q":"ドン・キホーテ 道頓堀店","lat":34.6692,"lng":135.504,"ic":"🛒"},{"id":"p1-7","d":1,"n":"은혜네 하우스 (복귀)","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🌙"},{"id":"p2-0","d":2,"n":"은혜네 하우스","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🏠"},{"id":"p2-1","d":2,"n":"닛폰바시역 (사카이스지선)","q":"日本橋駅 堺筋線","lat":34.666,"lng":135.506,"ic":"🚇"},{"id":"p2-2","d":2,"n":"후시미 이나리 신사","q":"伏見稲荷大社","lat":34.9671,"lng":135.7727,"ic":"⛩"},{"id":"p2-3","d":2,"n":"게이한 기온시조역","q":"祇園四条駅","lat":35.0037,"lng":135.7718,"ic":"🚃"},{"id":"p2-4","d":2,"n":"야사카의 탑","q":"八坂の塔 法観寺","lat":34.9988,"lng":135.7793,"ic":"🗼"},{"id":"p2-5","d":2,"n":"산넨자카 · 니넨자카 (점심)","q":"産寧坂","lat":34.9975,"lng":135.781,"ic":"🚶"},{"id":"p2-6","d":2,"n":"청수사","q":"清水寺","lat":34.9949,"lng":135.785,"ic":"🍁"},{"id":"p2-7","d":2,"n":"금각사","q":"金閣寺","lat":35.0394,"lng":135.7292,"ic":"🏛"},{"id":"p2-8","d":2,"n":"게이한 기온시조역 (복귀)","q":"祇園四条駅","lat":35.0037,"lng":135.7718,"ic":"🚏"},{"id":"umxh4egub0","d":2,"n":"천연온천 나니와노유","q":"천연온천 나니와노유","lat":34.7150085,"lng":135.5135576,"ic":"📍","ev":1},{"id":"umxh363b91","d":2,"n":"야키니쿠 후지모토 신사이바시점","q":"야키니쿠 후지모토 신사이바시점","lat":34.6698141,"lng":135.5052917,"ic":"📍","ev":1},{"id":"umxh363bd2","d":2,"n":"신시대 신지다이 오사카 난바 난산도리 점","q":"신시대 신지다이 오사카 난바 난산도리 점","lat":34.6630107,"lng":135.505436,"ic":"📍","ev":1},{"id":"p2-9","d":2,"n":"은혜네 하우스 (복귀)","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🌙"},{"id":"p3-0","d":3,"n":"은혜네 하우스","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🏠"},{"id":"p3-1","d":3,"n":"긴테쓰 닛폰바시역","q":"近鉄日本橋駅","lat":34.6663,"lng":135.5062,"ic":"🚃"},{"id":"p3-2","d":3,"n":"긴테쓰 나라역","q":"近鉄奈良駅","lat":34.6838,"lng":135.8282,"ic":"🚆"},{"id":"p3-3","d":3,"n":"나라공원 (사슴)","q":"奈良公園","lat":34.6851,"lng":135.843,"ic":"🦌"},{"id":"p3-4","d":3,"n":"도다이지 대불전","q":"東大寺 大仏殿","lat":34.689,"lng":135.8398,"ic":"🛕"},{"id":"p3-5","d":3,"n":"히가시무키 상점가 (점심)","q":"東向商店街 奈良","lat":34.6825,"lng":135.829,"ic":"🍱"},{"id":"p3-6","d":3,"n":"긴테쓰 나라역 (복귀)","q":"近鉄奈良駅","lat":34.6838,"lng":135.8282,"ic":"🚏"},{"id":"p3-7","d":3,"n":"은혜네 하우스 (휴식)","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🏠"},{"id":"p3-8","d":3,"n":"덴덴타운","q":"でんでんタウン 日本橋","lat":34.6605,"lng":135.506,"ic":"🎮"},{"id":"p3-9","d":3,"n":"도톤보리 (자유시간)","q":"道頓堀","lat":34.6687,"lng":135.5013,"ic":"🌃"},{"id":"p3-10","d":3,"n":"은혜네 하우스 (복귀)","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🌙"},{"id":"p4-0","d":4,"n":"은혜네 하우스","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🏠"},{"id":"p4-1","d":4,"n":"다니마치9초메역","q":"谷町九丁目駅","lat":34.665,"lng":135.5165,"ic":"🚇"},{"id":"p4-2","d":4,"n":"오사카성 천수각","q":"大阪城天守閣","lat":34.6873,"lng":135.5262,"ic":"🏯"},{"id":"p4-3","d":4,"n":"구로몬 시장","q":"黒門市場","lat":34.6656,"lng":135.5062,"ic":"🍢"},{"id":"p4-4","d":4,"n":"신사이바시스지 상점가","q":"心斎橋筋商店街","lat":34.6725,"lng":135.501,"ic":"🛍"},{"id":"p4-5","d":4,"n":"아메리카무라","q":"アメリカ村 三角公園","lat":34.6722,"lng":135.4985,"ic":"🎨"},{"id":"p4-6","d":4,"n":"우메다 (그랑 프론트)","q":"グランフロント大阪","lat":34.7045,"lng":135.495,"ic":"🍽"},{"id":"p4-7","d":4,"n":"우메다 스카이빌딩","q":"梅田スカイビル 空中庭園","lat":34.7053,"lng":135.4903,"ic":"🌆"},{"id":"p4-8","d":4,"n":"은혜네 하우스 (복귀)","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🧳"},{"id":"p5-0","d":5,"n":"은혜네 하우스 (체크아웃)","q":"大阪市中央区高津2丁目3-20 高津マンション","lat":34.6672,"lng":135.5118,"ic":"🔑"},{"id":"p5-1","d":5,"n":"난카이 난바역","q":"南海なんば駅","lat":34.6633,"lng":135.5027,"ic":"🚆"},{"id":"p5-2","d":5,"n":"간사이 국제공항","q":"関西国際空港","lat":34.4347,"lng":135.244,"ic":"✈"}]$j$::jsonb)
on conflict (key) do nothing;

-- API(PostgREST)가 새 테이블·함수를 바로 알아보게 함
notify pgrst, 'reload schema';
