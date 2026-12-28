-- Number of rows of each table as one JSON object.
SELECT json_object_agg(
    table_name,
    (xpath(
        '/row/c/text()',
        query_to_xml(format('SELECT count(*) AS c FROM %I', table_name), false, true, '')
    ))[1]::text::int
)
FROM information_schema.tables
WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name <> 'alembic_version';
