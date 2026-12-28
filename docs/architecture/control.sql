-- Control database: one for the whole platform. It knows who the tenants are and where their data
-- lives. It never holds customer content: no code, specification, prompt, result or secret value.
-- Run as the owner of the database. The roles platform_api and platform_worker must exist.
begin;

create table organisation (
    id         uuid primary key default gen_random_uuid(),
    name       text not null,
    created_at timestamptz not null default now()
);

create table person (
    id      uuid primary key default gen_random_uuid(),
    issuer  text not null,
    subject text not null,
    unique (issuer, subject)
);

create table membership (
    organisation_id uuid not null references organisation on delete cascade,
    person_id       uuid not null references person on delete cascade,
    role            text not null check (role in ('owner', 'admin', 'member')),
    primary key (organisation_id, person_id)
);

-- Where a tenant's data is. The references point into the secret store; values never stand here.
create table placement (
    organisation_id uuid primary key references organisation on delete cascade,
    database_name   text not null unique,
    credential_ref  text not null unique,
    key_ref         text not null unique,
    bucket          text not null unique
);

-- The only relation between tenants: one project, one guest organisation, always with an end.
create table project_grant (
    id                    uuid primary key default gen_random_uuid(),
    host_organisation_id  uuid not null references organisation on delete cascade,
    project_id            uuid not null,
    guest_organisation_id uuid not null references organisation on delete cascade,
    permission            text not null check (permission in ('read', 'contribute')),
    granted_by            uuid not null references person,
    expires_at            timestamptz not null,
    revoked_at            timestamptz,
    check (host_organisation_id <> guest_organisation_id)
);

create table tenant_limit (
    organisation_id   uuid primary key references organisation on delete cascade,
    max_running_steps integer not null check (max_running_steps >= 0)
);

-- A hint that a step may be ready: identifiers only. The tenant database is the source of truth, so
-- a lost, late or repeated row does no harm.
create table dispatch (
    step_id         uuid primary key,
    organisation_id uuid not null references tenant_limit on delete cascade,
    enqueued_at     timestamptz not null default clock_timestamp(),
    worker          text,
    lease_until     timestamptz
);
create index on dispatch (organisation_id, enqueued_at);

-- What a guest may open in a host's tenant right now. An empty result means no access.
create function guest_projects(host uuid, guest uuid)
returns table (project_id uuid, permission text)
language sql stable
begin atomic
    select g.project_id, g.permission
      from project_grant g
     where g.host_organisation_id = host
       and g.guest_organisation_id = guest
       and g.revoked_at is null
       and g.expires_at > now();
end;

-- The next step for a worker. The tenant with the fewest running steps goes first, and nobody gets
-- more than their limit, so one busy tenant cannot starve the others.
create function next_dispatch(for_worker text, lease interval)
returns table (organisation_id uuid, step_id uuid)
language plpgsql security definer set search_path = public, pg_temp as $$
#variable_conflict use_column
declare
    tenant record;
    picked uuid;
begin
    for tenant in
        select l.organisation_id as id, l.max_running_steps as allowed
          from tenant_limit l
          join dispatch d on d.organisation_id = l.organisation_id
         group by l.organisation_id, l.max_running_steps
        having count(*) filter (where d.lease_until > now()) < count(*)
         order by count(*) filter (where d.lease_until > now()), min(d.enqueued_at)
    loop
        -- One worker at a time counts a tenant's running steps, or two could pass the limit together.
        perform 1 from tenant_limit l where l.organisation_id = tenant.id for update skip locked;
        continue when not found;
        continue when (select count(*) from dispatch d
                        where d.organisation_id = tenant.id and d.lease_until > now()) >= tenant.allowed;

        update dispatch d set worker = for_worker, lease_until = now() + lease
         where d.step_id = (select w.step_id from dispatch w
                             where w.organisation_id = tenant.id
                               and (w.lease_until is null or w.lease_until <= now())
                             order by w.enqueued_at limit 1 for update skip locked)
        returning d.step_id into picked;
        if picked is not null then
            return query select tenant.id, picked;
            return;
        end if;
    end loop;
end $$;

create function extend_dispatch(step uuid, for_worker text, lease interval) returns boolean
language plpgsql security definer set search_path = public, pg_temp as $$
begin
    update dispatch d set lease_until = now() + lease
     where d.step_id = step and d.worker = for_worker and d.lease_until > now();
    return found;
end $$;

create function finish_dispatch(step uuid, for_worker text) returns boolean
language plpgsql security definer set search_path = public, pg_temp as $$
begin
    delete from dispatch d where d.step_id = step and d.worker = for_worker;
    return found;
end $$;

revoke all on all functions in schema public from public;
grant select, insert, update, delete on organisation, person, membership, project_grant, tenant_limit to platform_api;
grant select, insert, update on placement to platform_api;
grant select, insert on dispatch to platform_api;
grant execute on function guest_projects(uuid, uuid) to platform_api;

-- A worker finds a tenant's database and takes work. It cannot read people, members or grants.
grant select on placement to platform_worker;
grant execute on function next_dispatch(text, interval), extend_dispatch(uuid, text, interval),
                          finish_dispatch(uuid, text) to platform_worker;
commit;
