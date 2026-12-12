-- Run in database nullink_jobq after schema_pg.sql was applied as jobq_owner.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO "nullink-jobq", jobq_reader;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON principals, role_bindings, jobs, job_deps, approvals, leases, deliveries,
      wake_routes, events, completions, controls TO "nullink-jobq";
GRANT SELECT ON meta TO "nullink-jobq";
GRANT SELECT, INSERT ON audit TO "nullink-jobq";                -- append-only: no UPDATE/DELETE/TRUNCATE
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO "nullink-jobq";
GRANT SELECT ON v_progress_jobs, v_progress_deps, v_progress_controls TO jobq_reader;
