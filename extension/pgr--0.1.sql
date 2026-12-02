CREATE OR REPLACE FUNCTION pgr.capture_start(
    reset_stats boolean DEFAULT false,
    record_spoof boolean DEFAULT false
) RETURNS int
AS 'MODULE_PATHNAME', 'sql_capture_start'
LANGUAGE C PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgr.capture_stop() RETURNS boolean
AS 'MODULE_PATHNAME', 'sql_capture_stop'
LANGUAGE C STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgr.trace_start() RETURNS int
AS 'MODULE_PATHNAME', 'sql_trace_start'
LANGUAGE C STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgr.trace_stop() RETURNS boolean
AS 'MODULE_PATHNAME', 'sql_trace_stop'
LANGUAGE C STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgr.timings_start() RETURNS int
AS 'MODULE_PATHNAME', 'sql_timings_start'
LANGUAGE C STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgr.timings_stop() RETURNS boolean
AS 'MODULE_PATHNAME', 'sql_timings_stop'
LANGUAGE C STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgr.spoof_record_start(p_name text) RETURNS boolean
AS 'MODULE_PATHNAME', 'sql_spoof_record_start'
LANGUAGE C STRICT;

CREATE OR REPLACE FUNCTION pgr.spoof_record_stop() RETURNS boolean
AS 'MODULE_PATHNAME', 'sql_spoof_record_stop'
LANGUAGE C STRICT;

CREATE OR REPLACE FUNCTION pgr.spoof_replay_start(p_name text) RETURNS boolean
AS 'MODULE_PATHNAME', 'sql_spoof_replay_start'
LANGUAGE C STRICT;

CREATE OR REPLACE FUNCTION pgr.spoof_replay_stop() RETURNS boolean
AS 'MODULE_PATHNAME', 'sql_spoof_replay_stop'
LANGUAGE C STRICT;

CREATE OR REPLACE FUNCTION pgr.stats_get(
    reset_stats boolean DEFAULT false,
    OUT statements bigint,
    OUT commits bigint,
    OUT rollbacks bigint,
    OUT failed_commits bigint
)
AS 'MODULE_PATHNAME', 'sql_get_stats'
LANGUAGE C PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgr.session_dump(p_dir text, p_file text) RETURNS int
AS 'MODULE_PATHNAME', 'sql_session_dump'
LANGUAGE C STRICT;

CREATE OR REPLACE FUNCTION pgr.session_load(p_dir text, p_file text) RETURNS int
AS 'MODULE_PATHNAME', 'sql_session_restore'
LANGUAGE C STRICT;

CREATE OR REPLACE FUNCTION pgr.enable_debug_sessions(debug_enabled boolean) RETURNS void
AS 'MODULE_PATHNAME', 'sql_session_debug'
LANGUAGE C STRICT;

CREATE OR REPLACE FUNCTION pgr.ttdescribe(p_relids oid[] DEFAULT NULL)
RETURNS TABLE(relid oid, table_name text, columns_ddl text, post_ddl text)
LANGUAGE plpgsql AS $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT c.oid, c.relname
        FROM pg_class c
        WHERE c.relnamespace = pg_my_temp_schema()
          AND c.relkind = 'r'
          AND (p_relids IS NULL OR c.oid = ANY(p_relids))
        ORDER BY c.relname
    LOOP
        relid := r.oid;
        table_name := r.relname;

        SELECT string_agg(
                   format('%I %s%s%s',
                          a.attname,
                          format_type(a.atttypid, a.atttypmod),
                          CASE WHEN a.attnotnull THEN ' NOT NULL' ELSE '' END,
                          coalesce(' DEFAULT ' || pg_get_expr(d.adbin, d.adrelid), '')),
                   ', ' ORDER BY a.attnum)
        INTO columns_ddl
        FROM pg_attribute a
        LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped;

        SELECT coalesce(string_agg(s.ddl, ';' ORDER BY s.ord, s.ddl), '')
        INTO post_ddl
        FROM (
            SELECT 1 AS ord,
                   format('ALTER TABLE pg_temp.%I ADD CONSTRAINT %I %s',
                          r.relname, k.conname, pg_get_constraintdef(k.oid)) AS ddl
            FROM pg_constraint k
            WHERE k.conrelid = r.oid AND k.contype IN ('p', 'u', 'c')
            UNION ALL
            SELECT 2,
                   regexp_replace(pg_get_indexdef(i.indexrelid),
                                  ' ON (ONLY )?pg_temp_[0-9]+\.', ' ON pg_temp.')
            FROM pg_index i
            WHERE i.indrelid = r.oid
              AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid)
        ) s;

        RETURN NEXT;
    END LOOP;
END $$;
