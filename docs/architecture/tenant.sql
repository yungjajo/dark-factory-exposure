-- Tenant database: one per organisation, all with this same schema.
-- Run as the tenant's owner role, which must not be a superuser, with two psql variables:
--   organisation_id  the tenant this database belongs to
--   app_role         the login role the application uses for this tenant only
begin;

-- Checked by the application right after connecting: a wrong address must not go unnoticed.
create table tenant_info (
    only_row        boolean primary key default true check (only_row),
    organisation_id uuid not null
);
insert into tenant_info (organisation_id) values (:'organisation_id');

-- Second boundary, inside the tenant: which projects this transaction may touch. The application
-- sets app.projects to '*' for a member, or to a list of ids for a guest or a worker. Unset = none.
create function project_visible(project uuid) returns boolean
language sql stable
return coalesce(current_setting('app.projects', true), '') = '*'
    or project::text = any (string_to_array(coalesce(current_setting('app.projects', true), ''), ','));

create table project (
    id   uuid primary key default gen_random_uuid(),
    name text not null
);

-- Every child row carries project_id, and every foreign key includes it. Foreign keys are checked
-- without row policies, so a plain reference could point into a project the caller cannot see.
create table repository (
    id         uuid primary key default gen_random_uuid(),
    project_id uuid not null references project on delete cascade,
    clone_url  text not null,
    unique (project_id, id)
);

-- An agent identity with a role. The mandate is kept by its hash, so a result can always be traced
-- to the exact instructions that produced it.
create table seat (
    id             uuid primary key default gen_random_uuid(),
    project_id     uuid not null references project on delete cascade,
    role           text not null check (role in ('architect', 'builder', 'verifier', 'reviewer')),
    model          text not null,
    mandate_sha256 text not null check (mandate_sha256 ~ '^[0-9a-f]{64}$'),
    unique (project_id, id)
);

create table run (
    id            uuid primary key default gen_random_uuid(),
    project_id    uuid not null references project on delete cascade,
    repository_id uuid not null,
    spec_sha256   text not null check (spec_sha256 ~ '^[0-9a-f]{64}$'),
    token_budget  bigint not null check (token_budget > 0),
    tokens_used   bigint not null default 0,
    created_at    timestamptz not null default now(),
    unique (project_id, id),
    foreign key (project_id, repository_id) references repository (project_id, id)
);

create table step (
    id          uuid primary key default gen_random_uuid(),
    project_id  uuid not null,
    run_id      uuid not null,
    seat_id     uuid not null,
    kind        text not null,
    state       text not null default 'ready' check (state in ('ready', 'running', 'done', 'failed')),
    attempt     integer not null default 0,
    worker      text,
    lease_until timestamptz,
    not_before  timestamptz not null default now(),
    result_ref  text,
    unique (project_id, id),
    unique (project_id, run_id, id),
    foreign key (project_id, run_id) references run (project_id, id) on delete cascade,
    foreign key (project_id, seat_id) references seat (project_id, id)
);
create index on step (not_before) where state in ('ready', 'running');

create table step_dependency (
    project_id uuid not null,
    run_id     uuid not null,
    step_id    uuid not null,
    needs_id   uuid not null check (needs_id <> step_id),
    primary key (step_id, needs_id),
    foreign key (project_id, run_id, step_id) references step (project_id, run_id, id) on delete cascade,
    foreign key (project_id, run_id, needs_id) references step (project_id, run_id, id) on delete cascade
);

-- One exact commit offered for acceptance. A correction is a new candidate, never an edit.
create table candidate (
    id         uuid primary key default gen_random_uuid(),
    project_id uuid not null,
    run_id     uuid not null,
    seat_id    uuid not null,
    commit_sha text not null check (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    unique (project_id, id),
    unique (run_id, commit_sha),
    foreign key (project_id, run_id) references run (project_id, id) on delete cascade,
    foreign key (project_id, seat_id) references seat (project_id, id)
);

create table check_result (
    project_id   uuid not null,
    candidate_id uuid not null,
    seat_id      uuid not null,
    requirement  text not null,
    passed       boolean not null,
    evidence_ref text not null,
    primary key (candidate_id, seat_id, requirement),
    foreign key (project_id, candidate_id) references candidate (project_id, id) on delete cascade,
    foreign key (project_id, seat_id) references seat (project_id, id)
);

create table decision (
    candidate_id uuid primary key,
    project_id   uuid not null,
    seat_id      uuid not null,
    verdict      text not null check (verdict in ('approved', 'changes_requested')),
    foreign key (project_id, candidate_id) references candidate (project_id, id) on delete cascade,
    foreign key (project_id, seat_id) references seat (project_id, id)
);

create table audit_event (
    id         bigint generated always as identity primary key,
    project_id uuid not null references project on delete cascade,
    at         timestamptz not null default clock_timestamp(),
    actor      text not null,
    action     text not null,
    subject_id uuid not null
);

-- The factory's main rule, as a rule of the database instead of a sentence in a prompt.
create function guard_decision() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
declare
    author uuid;
begin
    -- The lock makes a check result that is being written at this moment wait, or be seen here.
    select seat_id into author from candidate where id = new.candidate_id for update;
    if new.seat_id = author then
        raise exception 'the author of a candidate cannot decide about it' using errcode = 'check_violation';
    end if;
    if not exists (select 1 from seat where id = new.seat_id and role = 'reviewer') then
        raise exception 'only a reviewer decides' using errcode = 'check_violation';
    end if;
    if new.verdict = 'approved' and (
        exists (select 1 from check_result where candidate_id = new.candidate_id and not passed)
        or not exists (select 1 from check_result
                        where candidate_id = new.candidate_id and passed and seat_id <> author)) then
        raise exception 'approval needs passed independent checks and no failed one' using errcode = 'check_violation';
    end if;
    return new;
end $$;
create trigger guard_decision before insert on decision for each row execute function guard_decision();

create function guard_check() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
    perform 1 from candidate where id = new.candidate_id for update;
    if exists (select 1 from decision where candidate_id = new.candidate_id) then
        raise exception 'the candidate is already decided' using errcode = 'check_violation';
    end if;
    return new;
end $$;
create trigger guard_check before insert on check_result for each row execute function guard_check();

-- Work on a step. The attempt number is the fence: a worker that lost its lease keeps an old number
-- and can no longer change anything, even if it wakes up later.
create function claim_step(step_id uuid, for_worker text, lease interval) returns integer
language plpgsql security definer set search_path = public, pg_temp as $$
declare
    claimed integer;
begin
    update step s
       set state = 'running', attempt = s.attempt + 1, worker = for_worker, lease_until = now() + lease
      from run r
     where s.id = claim_step.step_id
       and r.id = s.run_id
       and r.tokens_used < r.token_budget
       and ((s.state = 'ready' and s.not_before <= now()) or (s.state = 'running' and s.lease_until <= now()))
       and not exists (select 1 from step_dependency d join step n on n.id = d.needs_id
                        where d.step_id = s.id and n.state <> 'done')
    returning s.attempt into claimed;
    return claimed;
end $$;

create function extend_step(step_id uuid, held_attempt integer, lease interval) returns boolean
language plpgsql security definer set search_path = public, pg_temp as $$
begin
    update step s set lease_until = now() + lease
     where s.id = extend_step.step_id and s.state = 'running' and s.attempt = held_attempt;
    return found;
end $$;

-- Repeating the call after a lost answer is safe: it says true again and counts the tokens once.
create function finish_step(step_id uuid, held_attempt integer, succeeded boolean, result text, tokens bigint)
returns boolean
language plpgsql security definer set search_path = public, pg_temp as $$
declare
    outcome text := case when succeeded then 'done' else 'failed' end;
    of_run uuid;
begin
    if tokens is null or tokens < 0 then
        raise exception 'tokens must be zero or more' using errcode = 'check_violation';
    end if;
    update step s set state = outcome, result_ref = result, lease_until = null
     where s.id = finish_step.step_id and s.state = 'running' and s.attempt = held_attempt
    returning s.run_id into of_run;
    if found then
        update run set tokens_used = tokens_used + tokens where id = of_run;
        return true;
    end if;
    return exists (select 1 from step s where s.id = finish_step.step_id and s.attempt = held_attempt
                      and s.state = outcome and s.result_ref is not distinct from result);
end $$;

-- The model provider's limit is not a failure: the step goes back and starts again by itself.
create function defer_step(step_id uuid, held_attempt integer, until timestamptz, tokens bigint) returns boolean
language plpgsql security definer set search_path = public, pg_temp as $$
declare
    of_run uuid;
begin
    if tokens is null or tokens < 0 then
        raise exception 'tokens must be zero or more' using errcode = 'check_violation';
    end if;
    update step s set state = 'ready', not_before = until, worker = null, lease_until = null
     where s.id = defer_step.step_id and s.state = 'running' and s.attempt = held_attempt
    returning s.run_id into of_run;
    if not found then
        return false;
    end if;
    update run set tokens_used = tokens_used + tokens where id = of_run;
    return true;
end $$;

-- Every change leaves a trace with its actor. Without app.actor the change itself is refused.
create function record_audit() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
declare
    changed jsonb := to_jsonb(new);
begin
    insert into audit_event (project_id, actor, action, subject_id)
    values ((changed ->> 'project_id')::uuid, nullif(current_setting('app.actor', true), ''),
            tg_table_name || '.' || coalesce(changed ->> 'state', changed ->> 'verdict', lower(tg_op)),
            coalesce(changed ->> 'id', changed ->> 'candidate_id')::uuid);
    return null;
end $$;
create trigger audit after insert on run for each row execute function record_audit();
create trigger audit after insert or update of state, attempt on step for each row execute function record_audit();
create trigger audit after insert on candidate for each row execute function record_audit();
create trigger audit after insert on check_result for each row execute function record_audit();
create trigger audit after insert on decision for each row execute function record_audit();

-- FORCE puts the owner under the policies too, and with it the functions above.
alter table project enable row level security;
alter table project force row level security;
create policy project_scope on project using (project_visible(id)) with check (project_visible(id));
do $$
declare
    name text;
begin
    foreach name in array array['repository', 'seat', 'run', 'step', 'step_dependency', 'candidate',
                                'check_result', 'decision', 'audit_event'] loop
        execute format('alter table %I enable row level security', name);
        execute format('alter table %I force row level security', name);
        execute format('create policy project_scope on %I using (project_visible(project_id)) '
                       'with check (project_visible(project_id))', name);
    end loop;
end $$;

-- The application reads, adds, and changes a step only through the functions.
revoke all on all functions in schema public from public;
grant select on all tables in schema public to :"app_role";
grant insert on project, repository, seat, step_dependency, candidate, check_result, decision to :"app_role";
grant insert (id, project_id, repository_id, spec_sha256, token_budget) on run to :"app_role";
grant insert (id, project_id, run_id, seat_id, kind) on step to :"app_role";
grant execute on function project_visible(uuid), claim_step(uuid, text, interval),
    extend_step(uuid, integer, interval), finish_step(uuid, integer, boolean, text, bigint),
    defer_step(uuid, integer, timestamptz, bigint) to :"app_role";
commit;
