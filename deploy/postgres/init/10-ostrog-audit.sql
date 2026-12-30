-- Database and role for ostrog's audit log in the local stack. Development password.
--
-- In production, keep ownership and writing apart: let an owner role create the table
-- (start ostrog once, or run "ostrog audit-verify -postgres-dsn-env ..." as that role),
-- then run the service as a role that holds only
--   GRANT USAGE ON SCHEMA ... ; GRANT SELECT, INSERT ON audit, object_versions, grant_changes ... ;
--   GRANT SELECT, INSERT, UPDATE ON change_requests ... ;
--   GRANT SELECT, INSERT, UPDATE ON schema_settings ... ;
--   GRANT SELECT, INSERT, UPDATE, DELETE ON uploads, upload_settings ... ;
--   GRANT SELECT, INSERT, DELETE ON upload_versions ...   (when uploads are configured)
--   GRANT SELECT, INSERT, UPDATE, DELETE ON shared_state ...   (sessions, token hashes, people created at sign-in, the guard's ids)
-- Such a role cannot update or delete audit records or versions, nor drop the triggers
-- that refuse it.
CREATE ROLE ostrog LOGIN PASSWORD 'ostrog-dev-only';
CREATE DATABASE ostrog_audit OWNER ostrog;
