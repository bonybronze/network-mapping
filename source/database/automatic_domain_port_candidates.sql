-- An IP batch belongs to one DNS execution and one address family.
WITH current_dns AS (
    SELECT t.id AS parent, t.task_id AS parent_id, e.id AS execution, e.execution_id
    FROM scan_task t
    JOIN scan_task_execution e ON e.task_id = t.id AND e.execution_status = 'succeeded'
    WHERE t.generation_strategy = 'automatic_domain' AND t.task_kind = 'dns'
      AND t.task_status = 'succeeded'
      AND t.generation_metadata #>> '{automatic_domain,rule,root}' = $1
      AND t.generation_metadata #> '{automatic_domain,rule}' = $2
      AND t.dns_resolvers = $4 AND t.task_end_time > $6::BIGINT - $7::BIGINT * 1000
      AND dns_scan_task_enabled(t)
      AND NOT EXISTS (
          SELECT 1 FROM unnest(t.dns_targets) AS d(domain)
          WHERE NOT EXISTS (
              SELECT 1 FROM automatic_domain_candidate c
              WHERE c.root = $1 AND c.domain = d.domain AND c.dns_task_id = t.id
          )
      )
), eligible AS (
    SELECT d.*, a.ip_address, family(a.ip_address) AS family
    FROM current_dns d
    JOIN dns_resolved_address a ON a.execution_id = d.execution
    LEFT JOIN automatic_domain_port_target h ON h.root = $1 AND h.ip_address = a.ip_address
    LEFT JOIN scan_task prev ON prev.id = h.task_id
    WHERE family(a.ip_address) = ANY($5::INT[])
      AND automatic_domain_ip_allowed($2, $3, a.ip_address)
      AND (prev.id IS NULL OR prev.task_status NOT IN ('pending','running') AND (
           prev.generation_metadata #> '{automatic_domain,rule}' IS DISTINCT FROM $2
           OR prev.generation_metadata #> '{automatic_domain,resolvers}' IS DISTINCT FROM $4
           OR prev.task_port IS DISTINCT FROM $11
           OR COALESCE(prev.task_end_time,prev.task_create_time)
              <= $6::BIGINT - (CASE WHEN prev.task_status = 'succeeded' THEN $8::BIGINT ELSE $9::BIGINT END) * 1000
      ))
), first_group AS (
    SELECT parent, family FROM eligible ORDER BY parent, family LIMIT 1
), batch AS (
    SELECT e.* FROM eligible e JOIN first_group g USING (parent,family)
    ORDER BY ip_address LIMIT $10
)
SELECT parent,parent_id,execution,execution_id,family,ARRAY_AGG(host(ip_address)) AS addresses
FROM batch GROUP BY parent,parent_id,execution,execution_id,family
