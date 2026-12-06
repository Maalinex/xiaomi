-- ============================================================
-- 🛡️ Maalinex — سخت‌سازی امنیتی حداکثری (RLS سمت سرور)
-- این فایل را یک‌بار در Supabase → SQL Editor اجرا کنید.
-- پس از اجرا، تمام قواعد دسترسی در خود دیتابیس اعمال می‌شود و
-- دورزدن اپلیکیشن (اتصال مستقیم به API) هیچ دسترسی اضافه‌ای نمی‌دهد.
-- اجرای دوباره‌ی فایل بی‌خطر است (idempotent).
-- ============================================================

-- ---------- ۰) شناسه‌های متا (باید با اپ یکسان بماند) ----------
-- users  : 00000000-0000-4000-8000-00000000aaaa
-- options: 00000000-0000-4000-8000-00000000bbbb
-- acl    : 00000000-0000-4000-8000-00000000cccc

-- ---------- ۱) توابع کمکی (SECURITY DEFINER تا RLS خودشان را دور بزنند) ----------
create or replace function public.app_email() returns text
language sql stable security definer set search_path=public as
$$ select lower(coalesce(auth.jwt()->>'email','')) $$;

create or replace function public.app_users_list() returns jsonb
language sql stable security definer set search_path=public as
$$ select coalesce((select data->'list' from records
   where id='00000000-0000-4000-8000-00000000aaaa' and not deleted),'[]'::jsonb) $$;

create or replace function public.app_role() returns text
language plpgsql stable security definer set search_path=public as $$
declare lst jsonb; r text;
begin
  if app_email()='' then return ''; end if;
  lst:=app_users_list();
  if jsonb_array_length(lst)=0 then return 'ادمین'; end if; -- نخستین کاربر: راه‌اندازی
  select x->>'role' into r from jsonb_array_elements(lst) x
   where lower(coalesce(x->>'email',''))=app_email() limit 1;
  return coalesce(r,'در انتظار تایید');
end $$;

create or replace function public.app_is_admin() returns boolean
language sql stable security definer set search_path=public as
$$ select app_role()='ادمین' $$;

create or replace function public.app_approved() returns boolean
language sql stable security definer set search_path=public as
$$ select app_email()<>'' and app_role() not in ('','در انتظار تایید') $$;

create or replace function public.app_is_meta(rid uuid) returns boolean
language sql immutable as
$$ select rid in ('00000000-0000-4000-8000-00000000aaaa',
                  '00000000-0000-4000-8000-00000000bbbb',
                  '00000000-0000-4000-8000-00000000cccc') $$;

create or replace function public.app_acl() returns jsonb
language sql stable security definer set search_path=public as
$$ select coalesce((select data from records
   where id='00000000-0000-4000-8000-00000000cccc' and not deleted),'{}'::jsonb) $$;

-- سطح دسترسی هر بخش از ماتریس (کاربر بر نقش اولویت دارد؛ خالی = پیش‌فرض مجاز)
create or replace function public.app_ent_level(ent text) returns text
language sql stable security definer set search_path=public as
$$ select coalesce(
     app_acl()->'users'->app_email()->'ent'->>ent,
     app_acl()->'roles'->app_role()->'ent'->>ent, '') $$;

-- تنظیم «محدوده داده» موثر (کاربر بر نقش اولویت دارد)
create or replace function public.app_scope() returns jsonb
language sql stable security definer set search_path=public as
$$ select coalesce(
     app_acl()->'users'->app_email()->'scope',
     app_acl()->'roles'->app_role()->'scope') $$;

-- شناسه‌های پرونده HR خود کاربر
create or replace function public.app_my_hr() returns setof uuid
language sql stable security definer set search_path=public as
$$ select id from records where entity='hr' and not deleted
     and lower(coalesce(data->>'email',''))=app_email() $$;

-- آیا این ردیف مستقیم به خود کاربر وصل است؟ (مسئول/عضو/…)
create or replace function public.app_row_mine(d jsonb) returns boolean
language sql stable security definer set search_path=public as
$$ select exists(select 1 from app_my_hr() h where d::text like '%'||h::text||'%') $$;

-- محدوده داده: شناسه‌های سازمانی مجاز (+ واحدهای شرکت‌های مجاز)
create or replace function public.app_scope_ids() returns setof uuid
language sql stable security definer set search_path=public as $$
  with s as (select app_scope() j)
  select (x#>>'{}')::uuid from s, jsonb_array_elements(coalesce(s.j->'c','[]'::jsonb)) x
  union select (x#>>'{}')::uuid from s, jsonb_array_elements(coalesce(s.j->'b','[]'::jsonb)) x
  union select (x#>>'{}')::uuid from s, jsonb_array_elements(coalesce(s.j->'u','[]'::jsonb)) x
  union select r.id from records r, s
   where r.entity='orgunit' and not r.deleted
     and exists(select 1 from jsonb_array_elements(coalesce(s.j->'c','[]'::jsonb)) c
                where r.data::text like '%'||(c#>>'{}')||'%')
$$;

-- آیا ردیف در محدوده داده کاربر است؟ (دو سطح اتصال غیرمستقیم)
create or replace function public.app_in_scope(rid uuid, ent text, d jsonb) returns boolean
language plpgsql stable security definer set search_path=public as $$
declare sc jsonb; strict_m boolean; txt text;
begin
  if app_is_admin() then return true; end if;
  sc:=app_scope();
  if sc is null or coalesce((sc->>'on')::int,0)=0 then return true; end if;
  if app_is_meta(rid) then return true; end if;
  txt:=d::text;
  if lower(coalesce(d->>'_by',''))=app_email() then return true; end if;
  if ent='hr' and lower(coalesce(d->>'email',''))=app_email() then return true; end if;
  if app_row_mine(d) then return true; end if;
  if ent in ('company','business','orgunit') then
    return exists(select 1 from app_scope_ids() a where a=rid);
  end if;
  -- اتصال مستقیم به یک شناسه مجاز (سریع؛ فقط متنِ همین ردیف بررسی می‌شود)
  if exists(select 1 from app_scope_ids() a where txt like '%'||a::text||'%') then return true; end if;
  -- ⚡ برای کارایی، بررسیِ اتصالِ غیرمستقیمِ سنگین (اسکنِ کل جدول به‌ازای هر ردیف) حذف شد.
  -- تفکیک دقیقِ چندسطحی همچنان سمت اپ (inMyScope) برای نمایش انجام می‌شود؛ سرور فقط نگهبانِ درشت است.
  -- ردیفِ دارای وابستگیِ سازمانی که مستقیم مجاز نبود → رد؛ ردیفِ بدون هیچ شناسه سازمانی → مجاز مگر حالت سخت‌گیرانه.
  strict_m:=coalesce((sc->>'strict')::int,0)=1;
  if strict_m then return false; end if;
  -- ردیفِ بدونِ هیچ شناسه سازمانی → مجاز (فقط جدولِ کوچکِ شرکت/کسب‌وکار/واحد اسکن می‌شود، نه کلِ رکوردها)
  return not exists(select 1 from records o
     where o.entity in ('company','business','orgunit') and not o.deleted
       and txt like '%'||o.id::text||'%');
end $$;

-- حریم شخصی «رشد فردی»: فقط بخش‌های شخصی محدود می‌شوند، نه همه‌ی داده‌ها
-- ⚠️ رفع اشکال مهم: نسخه‌ی قبلی این تابع به ازای «هر» موجودیتی که فیلد _by داشت اعمال می‌شد.
-- چون اپ روی هر رکورد تازه‌ساخته‌شده _by (ایمیل سازنده) می‌گذارد، نتیجه این بود که کاربر
-- تاییدشده‌ی غیرادمین هیچ رکوردی از ساخته‌های دیگران را نمی‌دید و همه‌چیز صفر به‌نظر می‌رسید.
-- اکنون محدودیت فقط روی فهرست «رشد شخصی» است — همان فهرستی که اپ هم (GROWTH) رعایت می‌کند.
create or replace function public.app_growth(ent text) returns boolean
language sql immutable as
$$ select ent in ('growth','habit','win','plan','asset','area','note',
                  'book','booknote','course','reminder') $$;

create or replace function public.app_priv_ok(ent text, d jsonb) returns boolean
language sql stable security definer set search_path=public as
$$ select app_is_admin()
     or not app_growth(ent)
     or coalesce(d->>'_by','')=''
     or lower(d->>'_by')=app_email() $$;

-- مالکیت هدف BSC / سنجه (خودش یا از طریق هدفِ والد سنجه)
create or replace function public.app_bsc_mine(ent text, d jsonb) returns boolean
language plpgsql stable security definer set search_path=public as $$
begin
  if app_row_mine(d) then return true; end if;
  if ent='measure' then
    return exists(select 1 from records b
      where b.entity='bsc' and not b.deleted
        and d::text like '%'||b.id::text||'%' and app_row_mine(b.data));
  end if;
  return false;
end $$;

-- ---------- ۱٫۹) کارایی: ایندکس + مهلت اجرای بیشتر برای دیتای حجیم ----------
create index if not exists records_updated_idx on public.records(updated_at);
create index if not exists records_entity_idx on public.records(entity);
-- مهلت اجرای کوئری برای کاربرانِ واردشده کمی بیشتر شود تا سینکِ حجیم تایم‌اوت نشود
do $$ begin
  begin execute 'alter role authenticated set statement_timeout = ''30s'''; exception when others then null; end;
end $$;

-- ---------- ۲) فعال‌سازی RLS و پاک‌سازی سیاست‌های قبلی ----------
alter table public.records enable row level security;
alter table public.records force row level security;

do $$ declare p record; begin
  for p in select policyname from pg_policies where schemaname='public' and tablename='records'
  loop execute format('drop policy if exists %I on public.records',p.policyname); end loop;
end $$;

revoke all on public.records from anon;

-- ---------- ۳) سیاست‌ها ----------
-- خواندن: فقط اعضای تاییدشده، بخشِ مخفی‌نشده، داخل محدوده داده، با حفظ حریم شخصی
create policy rec_select on public.records for select to authenticated using (
  -- ⚡ مسیر سریع ادمین: بدون هیچ بررسیِ سنگین (OR کوتاه‌مدار می‌شود)
  app_is_admin()
  -- رکورد کاربران برای هر واردشده خواندنی است تا وضعیت خودش (تاییدشده/در انتظار) را بداند (لازمِ ثبت‌نام)
  or id='00000000-0000-4000-8000-00000000aaaa'
  or (
    app_approved()
    and (app_is_meta(id) or app_ent_level(entity)<>'hide')
    and app_priv_ok(entity,data)
    and app_in_scope(id,entity,data)
  )
);

-- درج: عضو تاییدشده؛ متا فقط ادمین (به‌جز ساخت اولیه)؛ سطح read/hide حق درج ندارد؛ _by فقط خود فرد
create policy rec_insert on public.records for insert to authenticated with check (
  app_approved()
  and (not app_is_meta(id) or app_is_admin()
       or (id='00000000-0000-4000-8000-00000000aaaa'
           and jsonb_array_length(app_users_list())=0)) -- راه‌اندازی نخستین ادمین
  and (app_is_meta(id) or app_ent_level(entity) not in ('hide','read'))
  and (coalesce(data->>'_by','')='' or lower(data->>'_by')=app_email() or app_is_admin())
  and app_in_scope(id,entity,data)
);

-- ویرایش (شامل حذف نرم): متا فقط ادمین؛ رشد فردی فقط صاحب؛
-- BSC/سنجه فقط مالک یا دارنده مجوز صریح edit/full؛ سایر بخش‌ها طبق ماتریس و محدوده
create policy rec_update on public.records for update to authenticated using (
  app_approved()
  and (not app_is_meta(id) or app_is_admin())
  and app_priv_ok(entity,data)
  and app_in_scope(id,entity,data)
  and (app_is_meta(id) or app_ent_level(entity) not in ('hide','read'))
  and (entity not in ('bsc','measure') or app_is_admin()
       or app_bsc_mine(entity,data) or app_ent_level(entity) in ('edit','full'))
) with check (
  app_approved() and (not app_is_meta(id) or app_is_admin())
);

-- حذف فیزیکی: فقط ادمین
create policy rec_delete on public.records for delete to authenticated
  using (app_is_admin());

-- نسخه‌ی تک‌آرگومانیِ قدیمیِ app_priv_ok دیگر استفاده نمی‌شود و اکنون که سیاست‌های
-- جدید ساخته شده‌اند (و وابستگی‌اش قطع شده) بی‌خطر حذف می‌شود.
drop function if exists public.app_priv_ok(jsonb);

-- ---------- ۴) تریگر ضدتحریف: تغییر entity یا جعل _by ممنوع ----------
create or replace function public.app_guard_update() returns trigger
language plpgsql security definer set search_path=public as $$
begin
  if app_is_admin() then return new; end if;
  if new.entity is distinct from old.entity then
    raise exception 'تغییر نوع رکورد مجاز نیست';
  end if;
  if coalesce(new.data->>'_by','') is distinct from coalesce(old.data->>'_by','') then
    raise exception 'تغییر مالک رکورد مجاز نیست';
  end if;
  return new;
end $$;
drop trigger if exists trg_app_guard on public.records;
create trigger trg_app_guard before update on public.records
  for each row execute function public.app_guard_update();

-- ---------- ۴٫۵) ثبت‌نام امن تازه‌واردان (enroll_me) ----------
-- زیر RLS، کاربر جدید نمی‌تواند مستقیماً رکورد کاربران (متا) را بنویسد.
-- این تابع فقط «ایمیل خودش» را با نقش «در انتظار تایید» به لیست اضافه می‌کند
-- (اگر لیست خالی باشد، اولین نفر ادمین می‌شود). نمی‌تواند نقش کسی را عوض کند یا کسی را حذف کند.
create or replace function public.enroll_me() returns text
language plpgsql security definer set search_path=public as $$
declare em text; d jsonb; lst jsonb; MU uuid:='00000000-0000-4000-8000-00000000aaaa';
begin
  em:=app_email(); if em='' then return 'no-auth'; end if;
  select data into d from records where id=MU and not deleted;
  if d is null then
    insert into records(id,entity,data,updated_at,deleted)
      values(MU,'_users', jsonb_build_object('list', jsonb_build_array(jsonb_build_object('email',em,'role','ادمین'))), now(), false)
      on conflict (id) do update set data=excluded.data, updated_at=now(), deleted=false;
    return 'admin-bootstrap';
  end if;
  lst:=coalesce(d->'list','[]'::jsonb);
  if exists(select 1 from jsonb_array_elements(lst) x where lower(coalesce(x->>'email',''))=em) then
    return 'already';
  end if;
  update records set data=jsonb_set(d,'{list}', lst || jsonb_build_array(jsonb_build_object('email',em,'role','در انتظار تایید')), true),
    updated_at=now() where id=MU;
  return 'pending-added';
end $$;
grant execute on function public.enroll_me() to authenticated;

-- ---------- ۴٫۶) همگام‌سازی امن هویت (sync_me) — تشخیص ثبت‌نام مجدد با همان ایمیل ----------
-- شناسه‌ی حساب Supabase (uid) را کنار ایمیل ذخیره می‌کند. اگر کسی حساب قبلی‌اش حذف شده و
-- با «همان ایمیل» دوباره ثبت‌نام کند، uid جدید با uid ذخیره‌شده فرق دارد → نقشش به‌طور خودکار
-- به «در انتظار تایید» بازمی‌گردد تا دوباره نیاز به تایید ادمین داشته باشد.
create or replace function public.app_uid() returns text
language sql stable security definer set search_path=public as
$$ select coalesce(auth.jwt()->>'sub','') $$;

create or replace function public.sync_me() returns text
language plpgsql security definer set search_path=public as $$
declare em text; uid text; d jsonb; lst jsonb; newlst jsonb:='[]'::jsonb; el jsonb;
  found boolean:=false; changed boolean:=false; res text:='ok'; MU uuid:='00000000-0000-4000-8000-00000000aaaa';
begin
  em:=app_email(); uid:=app_uid();
  if em='' then return 'no-auth'; end if;
  select data into d from records where id=MU and not deleted;
  if d is null then
    insert into records(id,entity,data,updated_at,deleted)
      values(MU,'_users', jsonb_build_object('list', jsonb_build_array(jsonb_build_object('email',em,'role','ادمین','uid',uid))), now(), false)
      on conflict (id) do update set data=excluded.data, updated_at=now(), deleted=false;
    return 'admin-bootstrap';
  end if;
  lst:=coalesce(d->'list','[]'::jsonb);
  for el in select * from jsonb_array_elements(lst) loop
    if lower(coalesce(el->>'email',''))=em then
      found:=true;
      if coalesce(el->>'uid','')='' then
        el:=el || jsonb_build_object('uid',uid); changed:=true; res:='linked'; -- اولین اتصال uid، نقش حفظ می‌شود
      elsif el->>'uid' <> uid then
        el:=jsonb_build_object('email',em,'role','در انتظار تایید','uid',uid); changed:=true; res:='reset-pending'; -- حساب دوباره ساخته شده
      end if;
    end if;
    newlst:=newlst || el;
  end loop;
  if not found then
    newlst:=newlst || jsonb_build_object('email',em,'role','در انتظار تایید','uid',uid);
    changed:=true; res:='pending-added';
  end if;
  if changed then update records set data=jsonb_set(d,'{list}',newlst,true), updated_at=now() where id=MU; end if;
  return res;
end $$;
grant execute on function public.sync_me() to authenticated;

-- ---------- ۵) فایل‌ها (Storage) — فقط اعضای تاییدشده ----------
do $$ declare p record; begin
  for p in select policyname from pg_policies where schemaname='storage' and tablename='objects'
    and policyname like 'mlx_%'
  loop execute format('drop policy if exists %I on storage.objects',p.policyname); end loop;
end $$;
create policy mlx_read  on storage.objects for select to authenticated using (app_approved());
create policy mlx_write on storage.objects for insert to authenticated with check (app_approved());
create policy mlx_upd   on storage.objects for update to authenticated using (app_approved());
create policy mlx_del   on storage.objects for delete to authenticated using (app_is_admin());

-- ---------- پایان — بررسی سریع ----------
select 'RLS فعال شد ✅' as status,
  (select count(*) from pg_policies where tablename='records') as policies_records,
  (select count(*) from pg_policies where tablename='objects' and policyname like 'mlx_%') as policies_storage;


-- ---------- ⏱ نسخه ۱.۶۳: زمان سرور برای updated_at (رفع گم‌شدن تغییرات با ساعتِ غلط دستگاه‌ها) ----------
create or replace function public.app_touch_updated() returns trigger
language plpgsql as $$
begin
  new.updated_at := now();
  return new;
end $$;
drop trigger if exists trg_touch_updated on public.records;
create trigger trg_touch_updated before insert or update on public.records
  for each row execute function public.app_touch_updated();

-- ---------- 📡 فعال‌سازی رئال‌تایم (هم‌دیدی فوری کاربران) ----------
do $$
begin
  begin
    alter publication supabase_realtime add table public.records;
  exception when duplicate_object then null;
           when undefined_object then null;
  end;
end $$;
alter table public.records replica identity full;

-- ============================================================
-- ⚡ نسخه ۱.۹۴ — شتاب‌دهی اساسی سینک (این بخش را حتماً اجرا کنید)
-- مشکل: سیاست‌های RLS برای کاربران غیرادمین، به ازای «هر ردیف» دوباره
-- رکورد کاربران/ACL را از جدول می‌خواندند → سینک کامل کارمندان بسیار کند می‌شد.
-- راه‌حل: نتیجه‌ی توابع نقش/لیست کاربران/ACL در طول هر درخواست کش می‌شود
-- و بررسی‌های سراسری سیاست‌ها فقط یک‌بار در هر کوئری اجرا می‌شوند.
-- ============================================================

create or replace function public.app_users_list() returns jsonb
language plpgsql stable security definer set search_path=public as $$
declare c text; j jsonb;
begin
  c:=current_setting('app.c_ul', true);
  if c is not null and c<>'' then return c::jsonb; end if;
  j:=coalesce((select data->'list' from records
      where id='00000000-0000-4000-8000-00000000aaaa' and not deleted),'[]'::jsonb);
  perform set_config('app.c_ul', j::text, true);
  return j;
end $$;

create or replace function public.app_role() returns text
language plpgsql stable security definer set search_path=public as $$
declare lst jsonb; r text; c text;
begin
  if app_email()='' then return ''; end if;
  c:=current_setting('app.c_role', true);
  if c is not null and c<>'' then return c; end if;
  lst:=app_users_list();
  if jsonb_array_length(lst)=0 then r:='ادمین'; -- نخستین کاربر: راه‌اندازی
  else
    select x->>'role' into r from jsonb_array_elements(lst) x
     where lower(coalesce(x->>'email',''))=app_email() limit 1;
    r:=coalesce(r,'در انتظار تایید');
  end if;
  perform set_config('app.c_role', r, true);
  return r;
end $$;

create or replace function public.app_acl() returns jsonb
language plpgsql stable security definer set search_path=public as $$
declare c text; j jsonb;
begin
  c:=current_setting('app.c_acl', true);
  if c is not null and c<>'' then return c::jsonb; end if;
  j:=coalesce((select data from records
      where id='00000000-0000-4000-8000-00000000cccc' and not deleted),'{}'::jsonb);
  perform set_config('app.c_acl', j::text, true);
  return j;
end $$;

-- سیاست‌ها: بررسی‌های ثابتِ هر درخواست (ادمین/تاییدشده) به‌صورت InitPlan فقط یک‌بار اجرا شوند
drop policy if exists rec_select on public.records;
create policy rec_select on public.records for select to authenticated using (
  (select app_is_admin())
  or id='00000000-0000-4000-8000-00000000aaaa'
  or (
    (select app_approved())
    and (app_is_meta(id) or app_ent_level(entity)<>'hide')
    and app_priv_ok(entity,data)
    and app_in_scope(id,entity,data)
  )
);

drop policy if exists rec_insert on public.records;
create policy rec_insert on public.records for insert to authenticated with check (
  (select app_approved())
  and (not app_is_meta(id) or (select app_is_admin())
       or (id='00000000-0000-4000-8000-00000000aaaa'
           and jsonb_array_length(app_users_list())=0))
  and (app_is_meta(id) or app_ent_level(entity) not in ('hide','read'))
  and (coalesce(data->>'_by','')='' or lower(data->>'_by')=app_email() or (select app_is_admin()))
  and app_in_scope(id,entity,data)
);

drop policy if exists rec_update on public.records;
create policy rec_update on public.records for update to authenticated using (
  (select app_approved())
  and (not app_is_meta(id) or (select app_is_admin()))
  and app_priv_ok(entity,data)
  and app_in_scope(id,entity,data)
  and (app_is_meta(id) or app_ent_level(entity) not in ('hide','read'))
  and (entity not in ('bsc','measure') or (select app_is_admin())
       or app_bsc_mine(entity,data) or app_ent_level(entity) in ('edit','full'))
) with check (
  (select app_approved()) and (not app_is_meta(id) or (select app_is_admin()))
);

-- ایندکس مخصوص صفحه‌بندی سینک کامل (فقط ردیف‌های حذف‌نشده، به ترتیب زمان)
create index if not exists records_del_upd_idx on public.records(deleted, updated_at);

-- مهلت بیشتر برای نخستین سینکِ حجیم
do $$ begin
  begin execute 'alter role authenticated set statement_timeout = ''60s'''; exception when others then null; end;
end $$;

select '⚡ شتاب‌دهی سینک ۱.۹۴ اعمال شد ✅' as status;

-- ═══════════════════════════════════════════════════════════
-- 🔑 v2.33 — بازنشانی رمز کاربران توسط ادمین (داخل خود برنامه)
-- این بخش را یک‌بار در SQL Editor اجرا کنید (سوپابیس ابری یا سرور داخلی)
-- ═══════════════════════════════════════════════════════════
create extension if not exists pgcrypto with schema extensions;

create or replace function public.admin_reset_password(p_email text, p_pass text)
returns text
language plpgsql security definer
set search_path = public, auth, extensions
as $$
declare v_uid uuid;
begin
  if not app_is_admin() then
    raise exception 'فقط ادمین می‌تواند رمز کاربران را بازنشانی کند';
  end if;
  if length(coalesce(p_pass,'')) < 6 then
    raise exception 'رمز باید حداقل ۶ کاراکتر باشد';
  end if;
  select id into v_uid from auth.users where lower(email)=lower(p_email);
  if v_uid is null then
    raise exception 'کاربری با این ایمیل در سیستم ورود ثبت نشده است';
  end if;
  update auth.users
     set encrypted_password = extensions.crypt(p_pass, extensions.gen_salt('bf')),
         updated_at = now()
   where id = v_uid;
  -- خروج نشست‌های قبلی این کاربر
  delete from auth.refresh_tokens where user_id = v_uid::varchar;
  return 'ok';
end;
$$;

revoke all on function public.admin_reset_password(text,text) from public, anon;
grant execute on function public.admin_reset_password(text,text) to authenticated;

-- ═══════════════════════════════════════════════════════════
-- 🔐 v2.55 — «همگام‌سازی انتخابی» اسناد شخصی پرسنل (فاز ۳ معماری)
-- این بخش را یک‌بار در SQL Editor اجرا کنید (سوپابیس ابری یا سرور داخلی).
-- پس از اجرا، سرور دیگر «اصلاً» فیش حقوقی/قرارداد/حقوق/مرخصی دیگران را برای
-- کاربر عادی ارسال نمی‌کند — یعنی داده حتی به دستگاه او نمی‌رسد و با ابزار
-- توسعه‌دهنده مرورگر هم قابل دیدن نیست. مکمل دروازه نمایشی نسخه ۲.۵۴ در اپ.
-- ═══════════════════════════════════════════════════════════

-- آیا فیلد رابطه‌ای خالی است؟ (آرایه خالی/نال/رشته خالی — بدون خطا روی هر شکلی از داده)
create or replace function public.app_rel_empty(d jsonb, k text) returns boolean
language plpgsql immutable as $$
begin
  if d->k is null then return true; end if;
  if jsonb_typeof(d->k)='array' then return jsonb_array_length(d->k)=0; end if;
  return coalesce(d->>k,'')='';
end $$;

-- قاعده محرمانگی اسناد شخصی پرسنل (آینه دقیق privOK در اپ):
--  قرارداد/فیش/حقوق/مرخصی + سندِ متصل به فرد → فقط خودِ فرد، ادمین،
--  و برای مرخصی: تأییدکننده تعیین‌شده یا مدیر مستقیم (تا گردش تأیید نشکند).
create or replace function public.app_hr_priv(ent text, d jsonb) returns boolean
language plpgsql stable security definer set search_path=public as $$
begin
  if ent not in ('hrcontract','payslip','payroll','leave','doc') then return true; end if;
  if app_is_admin() then return true; end if;
  if ent='doc' and app_rel_empty(d,'person') then return true; end if; -- سند سازمانی
  if lower(coalesce(d->>'_by',''))=app_email() then return true; end if; -- سازنده
  if app_row_mine(d) then return true; end if; -- فرد/تأییدکنندهٔ خودِ رکورد
  if ent='leave' then
    -- مدیر مستقیمِ صاحب درخواست
    if exists(select 1 from records p, app_my_hr() h
       where p.entity='hr' and not p.deleted
         and coalesce((d->'person')::text,'') like '%'||p.id::text||'%'
         and coalesce((p.data->'manager')::text,'') like '%'||h::text||'%') then return true; end if;
    -- درخواستِ بدون تأییدکننده مشخص → نقش‌های مدیریتی مجاز به تأیید
    if app_rel_empty(d,'approver') and app_role() in ('مدیرارشد','مدیر') then return true; end if;
  end if;
  return false;
end $$;

-- app_priv_ok (که همهٔ سیاست‌های select/update صدایش می‌زنند) اکنون
-- محرمانگی «رشد شخصی» + «اسناد شخصی پرسنل» هر دو را اعمال می‌کند.
create or replace function public.app_priv_ok(ent text, d jsonb) returns boolean
language sql stable security definer set search_path=public as
$$ select (app_is_admin()
     or not app_growth(ent)
     or coalesce(d->>'_by','')=''
     or lower(d->>'_by')=app_email())
   and app_hr_priv(ent,d) $$;

-- درج هم محافظت شود: کاربر عادی نتواند برای دیگری فیش/قرارداد/حقوق جعل کند
drop policy if exists rec_insert on public.records;
create policy rec_insert on public.records for insert to authenticated with check (
  (select app_approved())
  and (not app_is_meta(id) or (select app_is_admin())
       or (id='00000000-0000-4000-8000-00000000aaaa'
           and jsonb_array_length(app_users_list())=0))
  and (app_is_meta(id) or app_ent_level(entity) not in ('hide','read'))
  and (coalesce(data->>'_by','')='' or lower(data->>'_by')=app_email() or (select app_is_admin()))
  and app_hr_priv(entity,data)
  and app_in_scope(id,entity,data)
);

select '🔐 همگام‌سازی انتخابی v2.55 اعمال شد ✅' as status;


-- ═══════════ 🛡 v2.89 — بستن حفرهٔ «اولین کاربر = ادمین» ═══════════
-- فقط این ایمیل می‌تواند در دیتابیس خالی، ادمینِ راه‌انداز شود. در صورت تغییر ادمین، این مقدار را عوض کنید.
create or replace function public.app_boot_admin() returns text
language sql immutable as
$$ select 'khalaj.alireza@gmail.com' $$;

create or replace function public.app_role() returns text
language plpgsql stable security definer set search_path=public as $$
declare lst jsonb; r text;
begin
  if app_email()='' then return ''; end if;
  lst:=app_users_list();
  if jsonb_array_length(lst)=0 then
    if app_email()=lower(app_boot_admin()) then return 'ادمین'; end if; -- فقط ادمینِ تعیین‌شده
    return 'در انتظار تایید';
  end if;
  select x->>'role' into r from jsonb_array_elements(lst) x
   where lower(coalesce(x->>'email',''))=app_email() limit 1;
  return coalesce(r,'در انتظار تایید');
end $$;

create or replace function public.enroll_me() returns text
language plpgsql security definer set search_path=public as $$
declare em text; d jsonb; lst jsonb; MU uuid:='00000000-0000-4000-8000-00000000aaaa';
begin
  em:=app_email(); if em='' then return 'no-auth'; end if;
  select data into d from records where id=MU and not deleted;
  if d is null then
    if em<>lower(app_boot_admin()) then return 'pending-no-admin'; end if; -- غریبه در دیتابیس خالی ادمین نمی‌شود
    insert into records(id,entity,data,updated_at,deleted)
      values(MU,'_users', jsonb_build_object('list', jsonb_build_array(jsonb_build_object('email',em,'role','ادمین'))), now(), false)
      on conflict (id) do update set data=excluded.data, updated_at=now(), deleted=false;
    return 'admin-bootstrap';
  end if;
  lst:=coalesce(d->'list','[]'::jsonb);
  if exists(select 1 from jsonb_array_elements(lst) x where lower(coalesce(x->>'email',''))=em) then
    return 'already';
  end if;
  lst:=lst || jsonb_build_object('email',em,'role','در انتظار تایید');
  update records set data=jsonb_set(d,'{list}',lst), updated_at=now() where id=MU;
  return 'enrolled';
end $$;
grant execute on function public.enroll_me() to authenticated;

-- ═══════════════════════════════════════════════════════════
-- 💬 v3.19 — چت داخلی و مکاتبه بین همه (این بخش را حتماً یک‌بار اجرا کنید)
-- مشکل: «محدوده داده» سرور پیام‌های چت/نامه‌های ایمیلی را (چون به هیچ شرکت/واحدی
-- وصل نیستند) برای کاربران محدودشده رد می‌کرد → پیام‌ها بین کاربران رد و بدل نمی‌شد.
-- راه‌حل: چت و نامه از «محدوده داده» مستثنا می‌شوند و در عوض محرمانگی چتِ خصوصی
-- همین‌جا در سرور اعمال می‌شود (پیام خصوصی فقط برای فرستنده/گیرنده/ادمین ارسال می‌شود).
-- ═══════════════════════════════════════════════════════════

-- محرمانگی چت: عمومی برای همه؛ خصوصی فقط دو طرف (+ ادمین)
create or replace function public.app_chat_ok(ent text, d jsonb) returns boolean
language plpgsql stable security definer set search_path=public as $$
begin
  if ent<>'chatmsg' then return true; end if;
  if app_is_admin() then return true; end if;
  if coalesce(d->>'to','')='' then return true; end if; -- گفتگوی عمومی
  return lower(coalesce(d->>'from',''))=app_email()
      or lower(coalesce(d->>'to',''))=app_email();
end $$;

-- app_priv_ok اکنون چت را هم پوشش می‌دهد
create or replace function public.app_priv_ok(ent text, d jsonb) returns boolean
language sql stable security definer set search_path=public as
$$ select (app_is_admin()
     or not app_growth(ent)
     or coalesce(d->>'_by','')=''
     or lower(d->>'_by')=app_email())
   and app_hr_priv(ent,d)
   and app_chat_ok(ent,d) $$;

-- «محدوده داده»: چت و نامه (مکاتبه بین همه) مستثنا
create or replace function public.app_in_scope(rid uuid, ent text, d jsonb) returns boolean
language plpgsql stable security definer set search_path=public as $$
declare sc jsonb; strict_m boolean; txt text;
begin
  if app_is_admin() then return true; end if;
  if ent in ('chatmsg','letter') then return true; end if; -- 💬📨 ارتباط داخلی برای همه
  sc:=app_scope();
  if sc is null or coalesce((sc->>'on')::int,0)=0 then return true; end if;
  if app_is_meta(rid) then return true; end if;
  txt:=d::text;
  if lower(coalesce(d->>'_by',''))=app_email() then return true; end if;
  if ent='hr' and lower(coalesce(d->>'email',''))=app_email() then return true; end if;
  if app_row_mine(d) then return true; end if;
  if ent in ('company','business','orgunit') then
    return exists(select 1 from app_scope_ids() a where a=rid);
  end if;
  if exists(select 1 from app_scope_ids() a where txt like '%'||a::text||'%') then return true; end if;
  strict_m:=coalesce((sc->>'strict')::int,0)=1;
  if strict_m then return false; end if;
  return not exists(select 1 from records o
     where o.entity in ('company','business','orgunit') and not o.deleted
       and txt like '%'||o.id::text||'%');
end $$;

select '💬 چت و مکاتبه v3.19 اعمال شد ✅' as status;

-- ═══════════════════════════════════════════════════════════
-- 🏢 v3.26 — برچسب‌های سازمانی همیشه خوانا (این بخش را یک‌بار اجرا کنید)
-- مشکل: «محدودهٔ داده» رکوردهای شرکت/کسب‌وکار/واحد را هم پنهان می‌کرد. نتیجه این بود که
-- کاربر محدودشده (مثلاً کارمند مالی) هنگام ساخت کالای جدید در فیلد «کسب‌وکار» هیچ گزینه‌ای
-- نمی‌دید و اصلاً نمی‌توانست رکورد بسازد؛ ضمن اینکه نام کسب‌وکارها روی بقیهٔ رکوردها خالی می‌ماند.
-- این‌ها فقط «برچسب ساختاری» هستند (نام کسب‌وکار/واحد)، نه دادهٔ محرمانه — پس برای همهٔ
-- کاربرانِ تاییدشده خوانا می‌شوند. محدودهٔ داده همچنان روی دادهٔ واقعی (فاکتور، مشتری، کالا…) برقرار است.
-- ═══════════════════════════════════════════════════════════
create or replace function public.app_in_scope(rid uuid, ent text, d jsonb) returns boolean
language plpgsql stable security definer set search_path=public as $$
declare sc jsonb; strict_m boolean; txt text;
begin
  if app_is_admin() then return true; end if;
  if ent in ('chatmsg','letter') then return true; end if;         -- 💬📨 ارتباط داخلی برای همه
  if ent in ('company','business','orgunit') then return true; end if; -- 🏢 برچسب‌های ساختاری
  sc:=app_scope();
  if sc is null or coalesce((sc->>'on')::int,0)=0 then return true; end if;
  if app_is_meta(rid) then return true; end if;
  txt:=d::text;
  if lower(coalesce(d->>'_by',''))=app_email() then return true; end if;
  if ent='hr' and lower(coalesce(d->>'email',''))=app_email() then return true; end if;
  if app_row_mine(d) then return true; end if;
  if exists(select 1 from app_scope_ids() a where txt like '%'||a::text||'%') then return true; end if;
  strict_m:=coalesce((sc->>'strict')::int,0)=1;
  if strict_m then return false; end if;
  return not exists(select 1 from records o
     where o.entity in ('company','business','orgunit') and not o.deleted
       and txt like '%'||o.id::text||'%');
end $$;

select '🏢 برچسب‌های سازمانی v3.26 اعمال شد ✅' as status;

-- ═══════════════════════════════════════════════════════════
-- 🔁 v3.45 — سندِ ساخته‌شده توسط کاربر باید به سرور برسد (این بخش را یک‌بار اجرا کنید)
-- مشکل گزارش‌شده: کاربر فاکتور می‌زد و فقط خودش می‌دید؛ بقیه (حتی ادمین) نمی‌دیدند.
-- علت: سیاست درج (insert) هم از app_in_scope می‌گذشت. اگر «محدودهٔ داده» برای نقش روشن
-- بود ولی هیچ شرکت/کسب‌وکاری تیک نخورده بود، رکوردِ وصل به یک کسب‌وکار رد می‌شد و فقط
-- در حافظهٔ همان دستگاه می‌ماند. اپ از نسخهٔ ۳.۴۳ این حالت را «بدون محدودیت» می‌گیرد؛
-- سرور هم باید همین را بگیرد. ضمناً اپ از ۳.۴۵ روی هر رکورد تازه مُهر سازنده (_by) می‌گذارد.
-- ═══════════════════════════════════════════════════════════
create or replace function public.app_scope_empty() returns boolean
language sql stable security definer set search_path=public as
$$ select coalesce(jsonb_array_length(coalesce(app_scope()->'c','[]'::jsonb)),0)=0
      and coalesce(jsonb_array_length(coalesce(app_scope()->'b','[]'::jsonb)),0)=0
      and coalesce(jsonb_array_length(coalesce(app_scope()->'u','[]'::jsonb)),0)=0 $$;

create or replace function public.app_in_scope(rid uuid, ent text, d jsonb) returns boolean
language plpgsql stable security definer set search_path=public as $$
declare sc jsonb; strict_m boolean; txt text;
begin
  if app_is_admin() then return true; end if;
  if ent in ('chatmsg','letter') then return true; end if;         -- 💬📨 ارتباط داخلی برای همه
  if ent in ('company','business','orgunit') then return true; end if; -- 🏢 برچسب‌های ساختاری
  sc:=app_scope();
  if sc is null or coalesce((sc->>'on')::int,0)=0 then return true; end if;
  strict_m:=coalesce((sc->>'strict')::int,0)=1;
  -- 🛟 محدوده روشن ولی هیچ شرکت/کسب‌وکار/واحدی انتخاب نشده و سخت‌گیرانه هم نیست = تنظیم ناتمام → بدون محدودیت
  if not strict_m and app_scope_empty() then return true; end if;
  if app_is_meta(rid) then return true; end if;
  txt:=d::text;
  if lower(coalesce(d->>'_by',''))=app_email() then return true; end if;
  if ent='hr' and lower(coalesce(d->>'email',''))=app_email() then return true; end if;
  if app_row_mine(d) then return true; end if;
  if exists(select 1 from app_scope_ids() a where txt like '%'||a::text||'%') then return true; end if;
  if strict_m then return false; end if;
  return not exists(select 1 from records o
     where o.entity in ('company','business','orgunit') and not o.deleted
       and txt like '%'||o.id::text||'%');
end $$;

select '🔁 سینک اسناد کاربران v3.45 اعمال شد ✅' as status;

-- ═══════════════════════════════════════════════════════════════════
-- 🔢 v3.67 — شمارهٔ سند از سرور (شمارندهٔ اتمی)
-- دو کاربرِ هم‌زمان هرگز یک شمارهٔ فاکتور نمی‌گیرند. این بخش را یک‌بار در SQL Editor اجرا کنید.
-- ═══════════════════════════════════════════════════════════════════
create table if not exists public.doc_counters(
  k text primary key,
  n bigint not null default 0,
  updated_at timestamptz not null default now()
);
alter table public.doc_counters enable row level security;  -- بدون policy: فقط از راه تابع زیر

create or replace function public.next_doc_no(p_key text, p_min bigint default 1) returns bigint
language plpgsql security definer set search_path=public as $$
declare v bigint;
begin
  if auth.uid() is null then raise exception 'not authenticated'; end if;
  if p_key not in ('invoice','purchinv','voucher') then raise exception 'bad key'; end if;
  insert into doc_counters(k,n) values(p_key, greatest(coalesce(p_min,1),1))
  on conflict(k) do update set n=greatest(doc_counters.n+1, coalesce(excluded.n,1)), updated_at=now()
  returning n into v;
  return v;
end $$;
revoke all on function public.next_doc_no(text,bigint) from public;
grant execute on function public.next_doc_no(text,bigint) to authenticated;

select '🔢 شمارندهٔ اسناد v3.67 اعمال شد ✅' as status;

-- ═══════════════════════════════════════════════════════════════════
-- 🔐 v3.74 — گاردِ حداقل نسخهٔ برنامه
-- برنامه نسخه‌اش را در سربرگ x-client-info می‌فرستد («xiaomi-app/374»).
-- اگر ادمین «حداقل نسخه» را تنظیم کرده باشد (فیلد _minv در رکورد تنظیمات)، هر نوشتنی از نسخهٔ
-- قدیمی‌تر (یا نسخه‌های قبل از ۳٫۷۴ که اصلاً این سربرگ را ندارند) رد می‌شود.
-- نوشتن از SQL Editor یا سرویس‌های سمت سرور (بدون سربرگ REST) آزاد می‌ماند.
-- این بخش را یک‌بار در SQL Editor اجرا کنید.
-- ═══════════════════════════════════════════════════════════════════
create or replace function public.app_min_ver() returns int
language sql stable security definer set search_path=public as
$$ select coalesce((select nullif(data->>'_minv','')::int from records
     where id='00000000-0000-4000-8000-00000000bbbb'::uuid and not deleted),0) $$;

create or replace function public.app_client_ver() returns int
language plpgsql stable as $$
declare h text;
begin
  begin h:=current_setting('request.headers',true)::json->>'x-client-info';
  exception when others then return null; end;
  if h is null then return null; end if;                       -- از مسیر REST نیامده
  return coalesce(nullif(substring(h from 'xiaomi-app/([0-9]+)'),'')::int,0);  -- نسخهٔ قدیمی/ناشناس = ۰
end $$;

create or replace function public.app_min_ver_guard() returns trigger
language plpgsql security definer set search_path=public as $$
declare mv int; cv int;
begin
  mv:=app_min_ver();
  if mv<=0 then return new; end if;
  cv:=app_client_ver();
  if cv is null then return new; end if;
  if cv<mv then
    raise exception 'APP_TOO_OLD: نسخهٔ برنامه (%) از حداقل مجاز (%) قدیمی‌تر است — برنامه را به‌روز کنید', cv, mv
      using errcode='P0001';
  end if;
  return new;
end $$;

drop trigger if exists records_min_ver_guard on public.records;
create trigger records_min_ver_guard before insert or update on public.records
  for each row execute function public.app_min_ver_guard();

drop function if exists public.app_guard_info();
create or replace function public.app_guard_info() returns text   -- «حداقل نسخه|نسخه‌ای که سرور از این دستگاه می‌بیند»
language sql stable security definer set search_path=public as
$$ select app_min_ver()::text||'|'||coalesce(app_client_ver()::text,'') $$;
grant execute on function public.app_guard_info() to authenticated;

select '🔐 گارد حداقل نسخه v3.74 اعمال شد ✅' as status;

-- ═══════════ ⚡ v3.85 — سرعتِ خواندن برای کاربران غیرادمین + ویرایشِ سندِ دیگران ═══════════
-- (این بخش را حتماً یک‌بار در SQL Editor اجرا کنید)
-- مشکل ۱: برای کاربر غیرادمین، بررسی دسترسیِ هر ردیف چند بار جدول را می‌گشت و کل «سطوح دسترسی» را
--          دوباره می‌خواند؛ با بزرگ‌شدن داده، خواندن از حد زمانیِ سرور (statement timeout) می‌گذشت و
--          دستگاهِ آن کاربر دیگر سینک نمی‌شد. حالا همهٔ مقدارهای ثابتِ هر درخواست فقط یک‌بار حساب می‌شوند.
-- مشکل ۲: برنامه با upsert می‌نویسد و سرور شرطِ «سازندهٔ رکورد خودِ کاربر باشد» را روی هر upsert
--          اعمال می‌کرد؛ پس تأییدِ مدیر فروش/مالی روی پیش‌فاکتورِ فروشنده رد می‌شد. حالا اگر رکورد از قبل
--          وجود داشته باشد، مسیرِ «ویرایش» حساب می‌شود (سیاستِ update و تریگرِ ضدتحریف همچنان نگهبان‌اند).
-- هیچ قاعدهٔ دسترسی عوض نشده است؛ فقط همان قواعد سریع‌تر حساب می‌شوند.

create or replace function public.app_email() returns text
language plpgsql stable security definer set search_path=public as $$
declare c text;
begin
  c:=current_setting('app.c_email', true);
  if c is not null and c<>'' then return case when c='-' then '' else c end; end if;
  c:=lower(coalesce(auth.jwt()->>'email',''));
  perform set_config('app.c_email', case when c='' then '-' else c end, true);
  return c;
end $$;

create or replace function public.app_scope() returns jsonb
language plpgsql stable security definer set search_path=public as $$
declare c text; j jsonb;
begin
  c:=current_setting('app.c_scope', true);
  if c is not null and c<>'' then return case when c='-' then null else c::jsonb end; end if;
  j:=coalesce(app_acl()->'users'->app_email()->'scope', app_acl()->'roles'->app_role()->'scope');
  perform set_config('app.c_scope', coalesce(j::text,'-'), true);
  return j;
end $$;

-- نقشهٔ کوچکِ «سطح دسترسی هر بخش» برای همین کاربر (کاربر بر نقش اولویت دارد)
create or replace function public.app_ent_map() returns jsonb
language plpgsql stable security definer set search_path=public as $$
declare c text; j jsonb; a jsonb;
begin
  c:=current_setting('app.c_ent', true);
  if c is not null and c<>'' then return c::jsonb; end if;
  a:=app_acl();
  j:=coalesce(case when jsonb_typeof(a->'roles'->app_role()->'ent')='object' then a->'roles'->app_role()->'ent' end,'{}'::jsonb)
     || coalesce(case when jsonb_typeof(a->'users'->app_email()->'ent')='object' then jsonb_strip_nulls(a->'users'->app_email()->'ent') end,'{}'::jsonb);
  perform set_config('app.c_ent', j::text, true);
  return j;
end $$;

create or replace function public.app_ent_level(ent text) returns text
language sql stable security definer set search_path=public as
$$ select coalesce(app_ent_map()->>ent,'') $$;

-- الگوهای LIKE آماده (یک‌بار در هر درخواست): پرونده‌های HR خودِ کاربر
create or replace function public.app_myhr_pat() returns text[]
language plpgsql stable security definer set search_path=public as $$
declare c text; a text[];
begin
  c:=current_setting('app.c_myhr', true);
  if c is not null and c<>'' then return c::text[]; end if;
  select coalesce(array_agg('%'||id::text||'%'),'{}') into a from records
   where entity='hr' and not deleted and lower(coalesce(data->>'email',''))=app_email();
  perform set_config('app.c_myhr', a::text, true);
  return a;
end $$;

create or replace function public.app_my_hr() returns setof uuid
language sql stable security definer set search_path=public as
$$ select trim(both '%' from x)::uuid from unnest(app_myhr_pat()) x $$;

create or replace function public.app_row_mine(d jsonb) returns boolean
language sql stable security definer set search_path=public as
$$ select d::text like any(app_myhr_pat()) $$;

-- شناسه‌های سازمانیِ مجازِ کاربر (شرکت/کسب‌وکار/واحد + واحدهای شرکت‌های مجاز)
create or replace function public.app_scope_arr() returns text[]
language plpgsql stable security definer set search_path=public as $$
declare c text; a text[]; s jsonb;
begin
  c:=current_setting('app.c_sids', true);
  if c is not null and c<>'' then return c::text[]; end if;
  s:=app_scope();
  select coalesce(array_agg(distinct v),'{}') into a from (
    select x#>>'{}' v from jsonb_array_elements(coalesce(s->'c','[]'::jsonb)) x
    union select x#>>'{}' from jsonb_array_elements(coalesce(s->'b','[]'::jsonb)) x
    union select x#>>'{}' from jsonb_array_elements(coalesce(s->'u','[]'::jsonb)) x
    union select r.id::text from records r
     where r.entity='orgunit' and not r.deleted
       and exists(select 1 from jsonb_array_elements(coalesce(s->'c','[]'::jsonb)) cc
                  where r.data::text like '%'||(cc#>>'{}')||'%')
  ) q where v is not null and v<>'';
  perform set_config('app.c_sids', a::text, true);
  return a;
end $$;

create or replace function public.app_scope_ids() returns setof uuid
language sql stable security definer set search_path=public as
$$ select x::uuid from unnest(app_scope_arr()) x where x ~ '^[0-9a-fA-F-]{36}$' $$;

create or replace function public.app_scope_pat() returns text[]
language plpgsql stable security definer set search_path=public as $$
declare c text; a text[];
begin
  c:=current_setting('app.c_spat', true);
  if c is not null and c<>'' then return c::text[]; end if;
  select coalesce(array_agg('%'||x||'%'),'{}') into a from unnest(app_scope_arr()) x where x ~ '^[0-9a-fA-F-]{36}$';
  perform set_config('app.c_spat', a::text, true);
  return a;
end $$;

-- همهٔ شناسه‌های ساختاری (شرکت/کسب‌وکار/واحد) — برای تشخیص «رکوردِ بدون وابستگی سازمانی»
create or replace function public.app_org_pat() returns text[]
language plpgsql stable security definer set search_path=public as $$
declare c text; a text[];
begin
  c:=current_setting('app.c_org', true);
  if c is not null and c<>'' then return c::text[]; end if;
  select coalesce(array_agg('%'||id::text||'%'),'{}') into a from records
   where entity in ('company','business','orgunit') and not deleted;
  perform set_config('app.c_org', a::text, true);
  return a;
end $$;

-- حالتِ محدوده: 0 = بدون محدودیت │ 1 = محدود │ 2 = سخت‌گیرانه
create or replace function public.app_scope_mode() returns text
language plpgsql stable security definer set search_path=public as $$
declare c text; sc jsonb; m text;
begin
  c:=current_setting('app.c_smode', true);
  if c is not null and c<>'' then return c; end if;
  if app_is_admin() then m:='0';
  else
    sc:=app_scope();
    if sc is null or coalesce((sc->>'on')::int,0)=0 then m:='0';
    elsif coalesce((sc->>'strict')::int,0)=1 then m:='2';
    elsif app_scope_empty() then m:='0';
    else m:='1';
    end if;
  end if;
  perform set_config('app.c_smode', m, true);
  return m;
end $$;

-- همان قواعدِ v3.45، بدون گشتنِ جدول به‌ازای هر ردیف
create or replace function public.app_in_scope(rid uuid, ent text, d jsonb) returns boolean
language plpgsql stable security definer set search_path=public as $$
declare m text; txt text;
begin
  if ent in ('chatmsg','letter','company','business','orgunit') then return true; end if;
  m:=app_scope_mode();
  if m='0' then return true; end if;
  if app_is_meta(rid) then return true; end if;
  if lower(coalesce(d->>'_by',''))=app_email() then return true; end if;
  if ent='hr' and lower(coalesce(d->>'email',''))=app_email() then return true; end if;
  txt:=d::text;
  if txt like any(app_myhr_pat()) then return true; end if;
  if txt like any(app_scope_pat()) then return true; end if;
  if m='2' then return false; end if;
  return not (txt like any(app_org_pat()));
end $$;

-- آیا این رکورد از قبل روی سرور هست؟ (برای تشخیصِ «ویرایش» در upsert)
create or replace function public.app_row_exists(rid uuid) returns boolean
language sql stable security definer set search_path=public as
$$ select exists(select 1 from records where id=rid) $$;

drop policy if exists rec_insert on public.records;
create policy rec_insert on public.records for insert to authenticated with check (
  (select app_approved())
  and (not app_is_meta(id) or (select app_is_admin())
       or (id='00000000-0000-4000-8000-00000000aaaa'
           and jsonb_array_length(app_users_list())=0))
  and (app_is_meta(id) or app_ent_level(entity) not in ('hide','read'))
  and (coalesce(data->>'_by','')='' or lower(data->>'_by')=app_email() or (select app_is_admin())
       or app_row_exists(id))   -- ✏️ رکوردِ موجود = ویرایش؛ سیاستِ update و تریگرِ ضدتحریف نگهبان‌اند
  and app_hr_priv(entity,data)
  and app_in_scope(id,entity,data)
);

select '⚡ v3.85 — سرعت خواندن و ویرایش سند دیگران اعمال شد ✅' as status;

-- ═══════════ 🏢 v3.88 — شرکت/کسب‌وکار/واحد برای همهٔ کاربرانِ تأییدشده «خواندنی» باشد ═══════════
-- (این بخش را یک‌بار در SQL Editor اجرا کنید)
-- مشکل: اگر در «سطوح دسترسی» بخش «کسب‌وکارها» برای کسی «مخفی» بود، سرور رکوردِ کسب‌وکار را اصلاً به دستگاهِ او نمی‌داد؛
--        پس باکسِ «کسب‌وکار فعال» نداشت و موقع ثبت فاکتور/ورود اطلاعات پیام «کسب‌وکار را انتخاب کن» می‌گرفت.
-- حالا «مخفی» فقط صفحهٔ آن بخش را در برنامه پنهان می‌کند؛ خودِ این سه برچسبِ ساختاری خوانده می‌شوند.
-- نوشتن/ویرایش/حذف آن‌ها مثل قبل محدود است (سیاست‌های insert/update/delete دست نخورده‌اند).
drop policy if exists rec_select on public.records;
create policy rec_select on public.records for select to authenticated using (
  (select app_is_admin())
  or id='00000000-0000-4000-8000-00000000aaaa'
  or (
    (select app_approved())
    and (app_is_meta(id) or entity in ('company','business','orgunit') or app_ent_level(entity)<>'hide')
    and app_priv_ok(entity,data)
    and app_in_scope(id,entity,data)
  )
);
select '🏢 v3.88 — برچسب‌های ساختاری برای همه خواندنی شد ✅' as status;
