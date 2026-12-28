"""Tests of the boundaries in README.md, on a real PostgreSQL that this file starts and removes.

    python3 -B -m unittest test_boundaries

Needs the PostgreSQL programs (initdb, pg_ctl, psql, pg_dump, pg_restore), version 16 or later, on
PATH or in the folder PG_BIN names. Nothing else is installed and no existing server is touched.
"""

import os
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
PG_BIN = os.environ.get("PG_BIN", "")
SHA = "a" * 64
COMMIT = "b" * 40


class Refused(Exception):
    pass


def program(name):
    return os.path.join(PG_BIN, name) if PG_BIN else name


class Server:
    def __init__(self):
        self.home = tempfile.mkdtemp(prefix="a7-", dir="/tmp")
        self.env = {**os.environ, "LC_ALL": "C", "PGHOST": self.home, "PGPORT": "5432"}
        self.run("initdb", "-D", f"{self.home}/data", "-U", "admin", "-A", "trust", "-E", "UTF8")
        self.run("pg_ctl", "-D", f"{self.home}/data", "-w", "-l", f"{self.home}/log",
                 "-o", f"-c listen_addresses='' -k {self.home} -c fsync=off", "start")

    def run(self, name, *args):
        done = subprocess.run([program(name), *args], env=self.env, capture_output=True, text=True)
        if done.returncode:
            raise Refused(done.stderr.strip())
        return done.stdout.strip()

    def sql(self, database, role, text, projects=None, actor="test", variables=(), read_only=False):
        """Run in one transaction, with the scope the application would set. Returns the last line."""
        setup = [f"set local app.actor = '{actor}';" if actor else "",
                 f"set local app.projects = '{projects}';" if projects else ""]
        mode = "begin read only;" if read_only else "begin;"
        out = self.run("psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-U", role, "-d", database,
                       *[part for pair in variables for part in ("-v", "=".join(pair))],
                       "-c", mode, *[part for line in setup if line for part in ("-c", line)],
                       "-c", text, "-c", "commit")
        return out.splitlines()[-1] if out else ""

    def load(self, database, role, file, *variables):
        self.run("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", role, "-d", database,
                 *[part for pair in variables for part in ("-v", "=".join(pair))], "-f", str(HERE / file))

    def stop(self):
        try:
            self.run("pg_ctl", "-D", f"{self.home}/data", "-m", "immediate", "-w", "stop")
        finally:
            shutil.rmtree(self.home, ignore_errors=True)


def setUpModule():
    global pg, a, b
    pg = Server()
    unittest.addModuleCleanup(pg.stop)
    pg.sql("postgres", "admin", "create role platform_owner login; create role platform_api login; "
                                "create role platform_worker login")
    pg.run("createdb", "-U", "admin", "-O", "platform_owner", "control")
    pg.sql("control", "admin", "revoke connect, temporary on database control from public; "
                               "grant connect on database control to platform_api, platform_worker")
    pg.load("control", "platform_owner", "control.sql")
    a, b = Tenant("acme"), Tenant("bolt")


class Tenant:
    """What opening an account does: a row in control, and a database with two roles of its own."""

    def __init__(self, name):
        self.name, self.app, self.owner = name, f"{name}_app", f"{name}_owner"
        self.id = control(f"insert into organisation (name) values ('{name}') returning id")
        control(f"insert into tenant_limit values ('{self.id}', 2)")
        pg.sql("postgres", "admin", f"create role {self.owner} login; create role {self.app} login")
        pg.run("createdb", "-U", "admin", "-O", self.owner, name)
        pg.sql(name, "admin", f"revoke connect, temporary on database {name} from public; "
                              f"grant connect on database {name} to {self.app}")
        pg.load(name, self.owner, "tenant.sql", ("organisation_id", self.id), ("app_role", self.app))

    def sql(self, text, projects="*", **options):
        return pg.sql(self.name, self.app, text, projects=projects, **options)

    def project(self, budget=1000):
        return Project(self, budget)


class Project:
    def __init__(self, tenant, budget):
        self.tenant = tenant
        self.id = tenant.sql("insert into project (name) values ('p') returning id")
        self.repository = self.add("repository", "clone_url", "'https://git.example/r'")
        self.seats = {role: self.add("seat", "role, model, mandate_sha256", f"'{role}', 'm', '{SHA}'")
                      for role in ("builder", "verifier", "reviewer")}
        self.run = self.add("run", "repository_id, spec_sha256, token_budget",
                            f"'{self.repository}', '{SHA}', {budget}")

    def add(self, table, columns, values, returning="id"):
        return self.tenant.sql(f"insert into {table} (project_id, {columns}) "
                               f"values ('{self.id}', {values}) returning {returning}")

    def step(self, seat="builder"):
        return self.add("step", "run_id, seat_id, kind", f"'{self.run}', '{self.seats[seat]}', 'build'")

    def candidate(self, commit=COMMIT):
        return self.add("candidate", "run_id, seat_id, commit_sha",
                        f"'{self.run}', '{self.seats['builder']}', '{commit}'")

    def check(self, candidate, seat, passed, requirement="R1"):
        self.add("check_result", "candidate_id, seat_id, requirement, passed, evidence_ref",
                 f"'{candidate}', '{self.seats[seat]}', '{requirement}', {passed}, 'e'", "candidate_id")

    def decide(self, candidate, seat, verdict="approved"):
        return self.add("decision", "candidate_id, seat_id, verdict",
                        f"'{candidate}', '{self.seats[seat]}', '{verdict}'", "verdict")

    def claim(self, step, lease="1 minute", worker="w1"):
        return self.tenant.sql(f"select claim_step('{step}', '{worker}', '{lease}')", self.id)

    def finish(self, step, attempt, result="r", tokens=10):
        return self.tenant.sql(f"select finish_step('{step}', {attempt}, true, '{result}', {tokens})", self.id)


def control(text, role="platform_owner"):
    return pg.sql("control", role, text)


class TenantBoundary(unittest.TestCase):
    def test_a_tenant_role_opens_its_own_database_only(self):
        self.assertEqual(a.sql("select organisation_id from tenant_info"), a.id)
        for database in ("bolt", "control"):
            with self.assertRaisesRegex(Refused, "permission denied for database"):
                pg.sql(database, a.app, "select 1")

    def test_a_worker_cannot_read_people_or_grants(self):
        for table in ("person", "membership", "project_grant", "organisation"):
            with self.assertRaisesRegex(Refused, "permission denied"):
                control(f"select * from {table}", "platform_worker")

    def test_one_tenant_is_deleted_and_restored_alone(self):
        project, neighbour = a.project(), b.project()
        backup = f"{pg.home}/acme.dump"
        pg.run("pg_dump", "-U", "admin", "-Fc", "-f", backup, "acme")
        pg.run("dropdb", "-U", "admin", "acme")
        self.assertEqual(b.sql(f"select id from project where id = '{neighbour.id}'"), neighbour.id)
        pg.run("pg_restore", "-U", "admin", "--create", "--exit-on-error", "-d", "postgres", backup)
        self.assertEqual(a.sql(f"select id from project where id = '{project.id}'"), project.id)
        with self.assertRaisesRegex(Refused, "permission denied for database"):
            pg.sql("acme", b.app, "select 1")


class ProjectBoundary(unittest.TestCase):
    def test_every_table_with_project_data_is_under_a_forced_policy(self):
        open_tables = """select coalesce(string_agg(c.relname, ','), 'none') from pg_class c
            where c.relkind in ('r', 'p') and c.relnamespace = 'public'::regnamespace
              and c.relname <> 'tenant_info'
              and not (c.relrowsecurity and c.relforcerowsecurity
                       and exists (select 1 from pg_policy where polrelid = c.oid))"""
        self.assertEqual(a.sql(open_tables), "none")

    def test_without_a_scope_nothing_is_visible(self):
        a.project()
        self.assertEqual(a.sql("select count(*) from project", projects=None), "0")

    def test_a_guest_reaches_the_granted_project_only(self):
        mine, other = a.project(), a.project()
        for table in ("project", "repository", "seat", "run", "audit_event"):
            column = "id" if table == "project" else "project_id"
            self.assertEqual(a.sql(f"select string_agg(distinct {column}::text, ',') from {table}", mine.id), mine.id)
        with self.assertRaisesRegex(Refused, "row-level security"):
            a.sql(f"insert into repository (project_id, clone_url) values ('{other.id}', 'x')", mine.id)
        self.assertEqual(a.sql(f"select claim_step('{other.step()}', 'w', '1 minute') is null", mine.id), "t")

    def test_a_row_cannot_point_into_another_project(self):
        mine, other = a.project(), a.project()
        with self.assertRaisesRegex(Refused, "foreign key"):
            mine.add("run", "repository_id, spec_sha256, token_budget", f"'{other.repository}', '{SHA}', 1")

    def test_a_reading_guest_cannot_write(self):
        project = a.project()
        with self.assertRaisesRegex(Refused, "read-only transaction"):
            a.sql(f"insert into repository (project_id, clone_url) values ('{project.id}', 'x')",
                  project.id, read_only=True)

    def test_the_application_cannot_lift_the_boundary_or_rewrite_history(self):
        a.project()
        for text in ("alter table project disable row level security", "drop policy project_scope on project",
                     "update audit_event set actor = 'x'", "delete from audit_event",
                     "insert into audit_event (project_id, actor, action, subject_id) select id, 'x', 'x', id from project",
                     "update step set state = 'done'", "update run set tokens_used = 0"):
            with self.subTest(text), self.assertRaisesRegex(Refused, "must be owner|permission denied"):
                a.sql(text)


class Grants(unittest.TestCase):
    def test_a_grant_ends_by_date_and_by_revocation(self):
        person = control(f"insert into person (issuer, subject) values ('i', '{uuid.uuid4()}') returning id")
        project = uuid.uuid4()

        def grant(expires, revoked="null"):
            control(f"""delete from project_grant; insert into project_grant (host_organisation_id, project_id,
                guest_organisation_id, permission, granted_by, expires_at, revoked_at)
                values ('{a.id}', '{project}', '{b.id}', 'read', '{person}', {expires}, {revoked})""")
            return control(f"select count(*) from guest_projects('{a.id}', '{b.id}')", "platform_api")

        self.assertEqual(grant("now() + interval '1 day'"), "1")
        self.assertEqual(control(f"select count(*) from guest_projects('{b.id}', '{a.id}')"), "0")
        self.assertEqual(grant("now() - interval '1 second'"), "0")
        self.assertEqual(grant("now() + interval '1 day'", "now()"), "0")


class Acceptance(unittest.TestCase):
    def test_an_independent_reviewer_approves_after_passed_checks(self):
        project = a.project()
        candidate = project.candidate()
        project.check(candidate, "verifier", True)
        self.assertEqual(project.decide(candidate, "reviewer"), "approved")
        with self.assertRaisesRegex(Refused, "already decided"):
            project.check(candidate, "verifier", False, "R2")

    def test_what_cannot_be_approved(self):
        project = a.project()
        author = project.candidate("1" * 40)
        project.check(author, "verifier", True)
        with self.assertRaisesRegex(Refused, "author"):
            project.decide(author, "builder")
        with self.assertRaisesRegex(Refused, "only a reviewer"):
            project.decide(author, "verifier")

        own_checks_only = project.candidate("2" * 40)
        project.check(own_checks_only, "builder", True)
        one_failed = project.candidate("3" * 40)
        project.check(one_failed, "verifier", True, "R1")
        project.check(one_failed, "verifier", False, "R2")
        for candidate in (own_checks_only, one_failed):
            with self.assertRaisesRegex(Refused, "independent checks"):
                project.decide(candidate, "reviewer")
        self.assertEqual(project.decide(one_failed, "reviewer", "changes_requested"), "changes_requested")


class Steps(unittest.TestCase):
    def test_a_lost_worker_is_replaced_and_cannot_finish(self):
        project = a.project()
        step = project.step()
        self.assertEqual(project.claim(step, "0 seconds"), "1")
        self.assertEqual(project.claim(step, worker="w2"), "2")
        self.assertEqual(project.claim(step, worker="w3"), "")
        self.assertEqual(project.finish(step, 1), "f")
        self.assertEqual(project.finish(step, 2), "t")

    def test_a_repeated_finish_counts_once(self):
        project = a.project()
        step = project.step()
        project.claim(step)
        self.assertEqual([project.finish(step, 1), project.finish(step, 1)], ["t", "t"])
        self.assertEqual(project.finish(step, 1, result="another"), "f")
        self.assertEqual(a.sql(f"select tokens_used from run where id = '{project.run}'"), "10")

    def test_a_step_waits_for_its_dependency_and_for_the_budget(self):
        project = a.project(budget=10)
        first, second, third = project.step(), project.step(), project.step()
        project.add("step_dependency", "run_id, step_id, needs_id", f"'{project.run}', '{second}', '{first}'", "step_id")
        self.assertEqual(project.claim(second), "")
        project.claim(first)
        project.finish(first, 1, tokens=9)
        self.assertEqual(project.claim(second), "1")
        project.finish(second, 1, tokens=1)
        self.assertEqual(project.claim(third), "")

    def test_a_provider_limit_pauses_a_step_and_it_resumes(self):
        project = a.project()
        step = project.step()

        def defer(attempt, until):
            return a.sql(f"select defer_step('{step}', {attempt}, now() + interval '{until}', 1)", project.id)

        project.claim(step)
        self.assertEqual(defer(1, "1 hour"), "t")
        self.assertEqual(project.claim(step), "")
        other = project.step()
        project.claim(other)
        a.sql(f"select defer_step('{other}', 1, now(), 1)", project.id)
        self.assertEqual(project.claim(other), "2")

    def test_a_change_without_an_actor_is_refused_and_every_change_is_recorded(self):
        project = a.project()
        step = project.step()
        with self.assertRaisesRegex(Refused, "actor"):
            a.sql(f"select claim_step('{step}', 'w', '1 minute')", project.id, actor=None)
        project.claim(step)
        project.finish(step, 1)
        self.assertEqual(a.sql(f"select string_agg(action, ',' order by id) from audit_event where subject_id = '{step}'"),
                         "step.ready,step.running,step.done")


class Dispatch(unittest.TestCase):
    def test_limits_hold_and_a_busy_tenant_does_not_starve_another(self):
        for tenant, count in ((a, 5), (b, 1)):
            control(f"insert into dispatch (step_id, organisation_id) "
                    f"select gen_random_uuid(), '{tenant.id}' from generate_series(1, {count})", "platform_api")
        taken = [control("select organisation_id from next_dispatch('w', '1 minute')", "platform_worker")
                 for _ in range(4)]
        self.assertEqual(taken, [a.id, b.id, a.id, ""])

        step = control("select step_id from dispatch where worker = 'w' and organisation_id = "
                       f"'{a.id}' limit 1")
        self.assertEqual(control(f"select finish_dispatch('{step}', 'other')", "platform_worker"), "f")
        self.assertEqual(control(f"select finish_dispatch('{step}', 'w')", "platform_worker"), "t")
        self.assertEqual(control("select organisation_id from next_dispatch('w', '1 minute')", "platform_worker"), a.id)

    def test_workers_at_the_same_time_do_not_pass_the_limit(self):
        control("delete from dispatch")
        control(f"insert into dispatch (step_id, organisation_id) select gen_random_uuid(), '{a.id}' "
                "from generate_series(1, 5)", "platform_api")
        take = "select count(*) from next_dispatch('w', '1 minute')"
        self.assertEqual(control(take, "platform_worker"), "1")
        # One place is left. The first worker takes it and has not committed when the second one asks.
        first = subprocess.Popen([program("psql"), "-X", "-q", "-U", "platform_worker", "-d", "control",
                                  "-c", "begin", "-c", take, "-c", "select pg_sleep(60)"],
                                 env=pg.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        holding = "from pg_stat_activity where usename = 'platform_worker' and wait_event = 'PgSleep'"
        try:
            deadline = time.monotonic() + 30
            while pg.sql("control", "admin", f"select count(*) {holding}") != "1":
                self.assertLess(time.monotonic(), deadline, "the first worker did not start")
            self.assertEqual(control(take, "platform_worker"), "0")
        finally:
            pg.sql("control", "admin", f"select pg_terminate_backend(pid) {holding}")
            first.wait()


if __name__ == "__main__":
    unittest.main()
