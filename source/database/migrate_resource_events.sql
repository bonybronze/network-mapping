-- Resource invalidations contain identifiers only. PostgreSQL delivers NOTIFY
-- after commit and coalesces identical payloads within a transaction.
CREATE OR REPLACE FUNCTION notify_resource_change() RETURNS trigger AS $$
DECLARE
    row_data JSONB;
    resource_key TEXT;
    resource_owner INTEGER;
    execution_key TEXT;
BEGIN
    IF TG_OP = 'UPDATE' AND
       (to_jsonb(NEW) - ARRAY['lease_expires_at','lease_until','claim_token','locked_at','updated_at']) =
       (to_jsonb(OLD) - ARRAY['lease_expires_at','lease_until','claim_token','locked_at','updated_at']) THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'DELETE' THEN row_data := to_jsonb(OLD);
    ELSE row_data := to_jsonb(NEW); END IF;

    IF TG_ARGV[1] = 'execution' THEN
        SELECT t.task_id, t.user_id, e.execution_id
          INTO resource_key, resource_owner, execution_key
          FROM scan_task_execution e JOIN scan_task t ON t.id=e.task_id
         WHERE e.id=(row_data->>'execution_id')::INTEGER;
    ELSIF TG_ARGV[1] = 'task_execution' THEN
        SELECT task_id, user_id INTO resource_key, resource_owner
          FROM scan_task WHERE id=(row_data->>'task_id')::INTEGER;
        execution_key := row_data->>'execution_id';
    ELSIF TG_ARGV[1] = 'monitor_rule' THEN
        SELECT id::TEXT, created_by INTO resource_key, resource_owner
          FROM target_monitor_rule WHERE id=(row_data->>'rule_id')::UUID;
        IF resource_key IS NOT NULL THEN
            PERFORM pg_notify('nm_resource_events', json_build_object(
                'resource', 'monitor_runs',
                'key', COALESCE(row_data->>'run_id', row_data->>'id'),
                'owner', resource_owner, 'execution', NULL)::TEXT);
        END IF;
    ELSE
        resource_key := row_data->>TG_ARGV[1];
        IF TG_NARGS > 2 THEN resource_owner := (row_data->>TG_ARGV[2])::INTEGER; END IF;
    END IF;
    IF resource_key IS NOT NULL THEN
        PERFORM pg_notify('nm_resource_events', json_build_object(
            'resource', TG_ARGV[0], 'key', resource_key,
            'owner', resource_owner, 'execution', execution_key)::TEXT);
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE entry TEXT[];
BEGIN
    FOREACH entry SLICE 1 IN ARRAY ARRAY[
        ['data_import_task','imports','id','created_by'],
        ['data_export_task','exports','id','created_by'],
        ['federation_run','federation','id','requested_by'],
        ['domain_discovery_job','discovery','id','owner_id'],
        ['report_run','reports','id',''],
        ['report_delivery','reports','report_id',''],
        ['scan_task','tasks','task_id','user_id'],
        ['scan_task_execution','tasks','task_execution',''],
        ['scan_upload_stream','tasks','execution',''],
        ['scan_projection_outbox','tasks','execution',''],
        ['os_detection_outbox','tasks','execution',''],
        ['web_detection_outbox','tasks','execution',''],
        ['notification_inbox','inbox','id','user_id'],
        ['target_monitor_rule','monitor_rules','id','created_by'],
        ['target_monitor_run','monitor_rules','monitor_rule',''],
        ['target_monitor_change','monitor_rules','monitor_rule','']
    ] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS resource_changed ON %I', entry[1]);
        EXECUTE format('CREATE TRIGGER resource_changed AFTER INSERT OR UPDATE OR DELETE ON %I
            FOR EACH ROW EXECUTE FUNCTION notify_resource_change(%L,%L,%L)',
            entry[1],entry[2],entry[3],entry[4]);
    END LOOP;
END;
$$;
