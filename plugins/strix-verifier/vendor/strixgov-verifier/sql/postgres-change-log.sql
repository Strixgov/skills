-- Strix change log for PostgreSQL 13 or later.
--
-- The database writes one line for every statement that changes a watched table,
-- whoever made the change. `strix-verify changes` then finds the ones with no
-- Strix receipt.
--
-- Run it as the owner of the tables, then:  SELECT strix_log.watch('public.customers');
--
-- It records which table, what kind of change, how many rows, which login and
-- the receipt id. It never records the data itself.
--
-- The log is only as independent as its owner. Neither the agent nor the Strix
-- gateway may log in as the tables' owner or as a superuser: they could switch
-- it off. If a line cannot be written, the change fails too.
--
-- Watch each partition as well as its parent: a change made directly to a
-- partition does not reach the parent's triggers. DROP TABLE is not recorded.

BEGIN;

CREATE SCHEMA strix_log;

CREATE TABLE strix_log.changes (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  txid        text NOT NULL DEFAULT pg_current_xact_id()::text,
  at          timestamptz NOT NULL DEFAULT clock_timestamp(),
  table_name  text NOT NULL,
  operation   text NOT NULL,
  row_count   bigint,            -- not known for TRUNCATE
  login       text NOT NULL,     -- the login, which SET ROLE does not change
  application text,
  receipt_id  text               -- set by the tool: set_config('strix.receipt_id', ...)
);

CREATE FUNCTION strix_log.record() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
DECLARE
  n bigint;
BEGIN
  IF TG_OP <> 'TRUNCATE' THEN
    SELECT count(*) INTO n FROM changed;
    IF n = 0 THEN RETURN NULL; END IF;
  END IF;
  INSERT INTO strix_log.changes (table_name, operation, row_count, login, application, receipt_id)
  VALUES (TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME, TG_OP, n, session_user,
          current_setting('application_name', true),
          nullif(left(current_setting('strix.receipt_id', true), 200), ''));
  RETURN NULL;
END $$;

CREATE FUNCTION strix_log.watch(target regclass) RETURNS void
LANGUAGE plpgsql SET search_path = '' AS $$
BEGIN
  EXECUTE format('CREATE TRIGGER strix_log_insert AFTER INSERT ON %s REFERENCING NEW TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION strix_log.record()', target);
  EXECUTE format('CREATE TRIGGER strix_log_update AFTER UPDATE ON %s REFERENCING NEW TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION strix_log.record()', target);
  EXECUTE format('CREATE TRIGGER strix_log_delete AFTER DELETE ON %s REFERENCING OLD TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION strix_log.record()', target);
  EXECUTE format('CREATE TRIGGER strix_log_truncate AFTER TRUNCATE ON %s FOR EACH STATEMENT EXECUTE FUNCTION strix_log.record()', target);
  -- ALWAYS: also when session_replication_role would skip ordinary triggers.
  EXECUTE format('ALTER TABLE %s ENABLE ALWAYS TRIGGER strix_log_insert, ENABLE ALWAYS TRIGGER strix_log_update, ENABLE ALWAYS TRIGGER strix_log_delete, ENABLE ALWAYS TRIGGER strix_log_truncate', target);
END $$;

-- What is watched right now. Anything under 4, or missing, is not fully logged.
CREATE VIEW strix_log.watched AS
  SELECT tgrelid::regclass::text AS table_name, count(*) FILTER (WHERE tgenabled = 'A') AS triggers_on
  FROM pg_trigger WHERE tgfoid = 'strix_log.record'::regproc GROUP BY tgrelid;

REVOKE ALL ON SCHEMA strix_log FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA strix_log FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA strix_log FROM PUBLIC;

COMMIT;
