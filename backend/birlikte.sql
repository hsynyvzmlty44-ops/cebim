begin;
create schema if not exists cebim_private;
revoke all on schema cebim_private from public, anon, authenticated;
create table cebim_private.rooms(
 id uuid primary key default gen_random_uuid(),
 invite_hash bytea unique, expires_at timestamptz
);
create table cebim_private.members(
 owner_id uuid primary key references auth.users on delete cascade,
 room_id uuid not null references cebim_private.rooms on delete cascade,
 seat int not null check(seat in (1,2)),
 device_hash bytea not null,
 payload jsonb,
 updated_at timestamptz,
 unique(room_id,seat)
);
alter table cebim_private.rooms enable row level security;
alter table cebim_private.members enable row level security;

create function cebim_private.share(action text, device text, invite text, data jsonb)
returns jsonb language plpgsql security definer set search_path='' as $$
declare
 u uuid := auth.uid(); r uuid; myseat int; h bytea; dh bytea; partner jsonb;
begin
 if u is null then raise exception 'Giriş gerekli'; end if;
 if not exists(select 1 from auth.sessions s where s.id=(auth.jwt()->>'session_id')::uuid and s.user_id=u and (s.not_after is null or s.not_after>now())) then raise exception 'Oturum sona erdi'; end if;
 if action is null or action not in ('create','join','renew','leave','push','read') then raise exception 'Geçersiz işlem'; end if;
 if device is null or device !~ '^[0-9a-f]{64}$' then raise exception 'Cihaz anahtarı geçersiz'; end if;
 dh := sha256(convert_to(device,'UTF8'));
 perform pg_advisory_xact_lock(hashtextextended(u::text,0));
 select room_id,seat into r,myseat from cebim_private.members where owner_id=u;
 if r is not null then
   perform 1 from cebim_private.rooms where id=r for update;
   if not found then return jsonb_build_object('active',false); end if;
 end if;
 if action='leave' then
   delete from cebim_private.rooms where id=r;
   return jsonb_build_object('active',false);
 end if;
 if action in ('create','join','renew') then
   if invite is null or invite !~ '^[0-9a-f]{32}$' then raise exception 'Davet kodu geçersiz'; end if;
   h := sha256(convert_to(invite,'UTF8'));
   if action='renew' then
     if myseat is distinct from 1 or exists(select 1 from cebim_private.members where room_id=r and seat=2) then raise exception 'Davet yenilenemedi'; end if;
     update cebim_private.rooms set invite_hash=h, expires_at=now()+interval '24 hours' where id=r;
   else
     if r is not null then raise exception 'Bu hesap zaten eşleşmiş'; end if;
     if action='create' then
       insert into cebim_private.rooms(invite_hash,expires_at) values(h,now()+interval '24 hours') returning id into r;
       myseat:=1;
     else
       update cebim_private.rooms set invite_hash=null,expires_at=null where invite_hash=h and expires_at>now() returning id into r;
       if r is null then raise exception 'Davet kullanılmış veya süresi dolmuş'; end if;
       myseat:=2;
     end if;
     insert into cebim_private.members(owner_id,room_id,seat,device_hash) values(u,r,myseat,dh);
   end if;
 end if;
 if r is null then return jsonb_build_object('active',false); end if;
 if action in ('push','join','create') then
   if jsonb_typeof(data) is distinct from 'object' or octet_length(data::text)>4000000 then raise exception 'Kayıt boyutu geçersiz'; end if;
   update cebim_private.members set payload=data,updated_at=now() where owner_id=u and device_hash=dh;
   if not found then raise exception 'Kayıtlar eşleştiğin telefondan güncellenebilir'; end if;
 end if;
 select jsonb_build_object('data',payload,'at',updated_at) into partner from cebim_private.members where room_id=r and owner_id<>u;
 return jsonb_build_object('active',true,'seat',myseat,'writer',exists(select 1 from cebim_private.members where owner_id=u and device_hash=dh),'own',(select payload from cebim_private.members where owner_id=u),'partner',partner);
end $$;
revoke all on function cebim_private.share(text,text,text,jsonb) from public,anon;
grant usage on schema cebim_private to authenticated;
grant execute on function cebim_private.share(text,text,text,jsonb) to authenticated;
create function public.cebim_share(action text,device text,invite text default '',data jsonb default null)
returns jsonb language sql security invoker set search_path='' as $$ select cebim_private.share(action,device,invite,data) $$;
revoke all on function public.cebim_share(text,text,text,jsonb) from public,anon;
grant execute on function public.cebim_share(text,text,text,jsonb) to authenticated;
commit;