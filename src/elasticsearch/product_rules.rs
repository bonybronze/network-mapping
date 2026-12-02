//! Replay only product projections; immutable observations and other enrichments stay intact.
use super::os_detection::service_evidence_reference;
use super::*;

const UPDATE_PRODUCTS: &str = r#"
    boolean matches = ctx._source.service_observation_ref != null &&
        ctx._source.service_observation_ref.id == params.reference.id &&
        ctx._source.service_observed_at_ms == params.observed_at;
    boolean legacy = params.allow_legacy &&
        (ctx._source.service_observation_ref == null || ctx._source.service_observation_ref.observed_at != ctx._source.service_observed_at_ms) &&
        ctx._source.user_id == params.user_id && ctx._source.service_observed_at_ms == params.observed_at &&
        ctx._source.service == params.service && ctx._source.banner == params.banner;
    def old = ctx._source.product_identification;
    boolean newer = old == null || old.ruleset_revision == null ||
        (old.evaluator_revision == null || old.evaluator_revision <= params.identification.evaluator_revision) &&
        old.ruleset_revision <= params.identification.ruleset_revision;
    if (!(matches || legacy) || !newer) { ctx.op = 'noop'; return; }
    def products = new ArrayList();
    for (def product : params.products) { if (product.category != 'mining_software') products.add(product); }
    if (ctx._source.products != null) {
        for (def product : ctx._source.products) { if (product.category == 'mining_software') products.add(product); }
    }
    def identification = new HashMap(params.identification);
    if (old != null && old.xmrig_attempt != null) identification.xmrig_attempt = old.xmrig_attempt;
    boolean suspected = false;
    for (def product : products) { if (product.assessment == 'suspected') suspected = true; }
    if (!products.isEmpty()) identification.status = suspected ? 'suspected' : 'identified';
    ctx._source.products = products;
    ctx._source.product_identification = identification;
    ctx._source.jarm = identification.jarm == null ? null : identification.jarm.fingerprint;
"#;

impl ElasticsearchService {
    pub(super) async fn process_product_rule_backfill(&self, pool: &Pool) -> Result<(), String> {
        let token = Uuid::new_v4();
        let row=pool.get().await.map_err(|e|e.to_string())?.query_opt(
            "UPDATE product_rule_backfill SET claim_token=$1,lease_expires_at=clock_timestamp()+INTERVAL '120 seconds' \
             WHERE revision=(SELECT active_revision FROM product_rule_library WHERE singleton) AND NOT completed \
             AND (lease_expires_at IS NULL OR lease_expires_at<clock_timestamp()) RETURNING revision,cursor",
            &[&token]).await.map_err(|e|e.to_string())?;
        let Some(row) = row else {
            return Ok(());
        };
        let revision: i32 = row.get("revision");
        let cursor: Option<Value> = row.get("cursor");
        let snapshot = crate::service_products::rules_snapshot();
        if snapshot.stamp.revision != revision as u32 {
            pool.get().await.map_err(|e|e.to_string())?.execute("UPDATE product_rule_backfill SET lease_expires_at=NULL WHERE revision=$1 AND claim_token=$2",&[&revision,&token]).await.map_err(|e|e.to_string())?;
            return Ok(());
        }
        let work = self.refresh_product_page(pool, cursor.clone(), &snapshot);
        tokio::pin!(work);
        let mut heartbeat = interval(Duration::from_secs(30));
        heartbeat.tick().await;
        let outcome = loop {
            tokio::select! {
                result=&mut work => break result,
                _=heartbeat.tick()=>{
                    let count=pool.get().await.map_err(|e|e.to_string())?.execute("UPDATE product_rule_backfill SET lease_expires_at=clock_timestamp()+INTERVAL '120 seconds' WHERE revision=$1 AND claim_token=$2 AND lease_expires_at>clock_timestamp()",&[&revision,&token]).await.map_err(|e|e.to_string())?;
                    if count!=1 {return Err("Product rule backfill lease lost".into());}
                }
            }
        };
        let connection = pool.get().await.map_err(|e| e.to_string())?;
        match outcome {
            Ok((cursor, count, skipped, done)) => {
                let updated=connection.execute("UPDATE product_rule_backfill SET cursor=$3,processed=processed+$4,completed=$5,skipped=skipped+$6,lease_expires_at=NULL,claim_token=NULL,last_error=NULL,updated_at=clock_timestamp() WHERE revision=$1 AND claim_token=$2 AND lease_expires_at>clock_timestamp()",&[&revision,&token,&cursor,&count,&done,&skipped]).await.map_err(|e|e.to_string())?;
                if updated != 1 {
                    return Err("Product rule backfill lease lost before checkpoint".into());
                }
            }
            Err(error) => {
                let message: String = error.chars().take(1000).collect();
                connection.execute("UPDATE product_rule_backfill SET last_error=$3,lease_expires_at=clock_timestamp()+INTERVAL '30 seconds',claim_token=NULL,updated_at=clock_timestamp() WHERE revision=$1 AND claim_token=$2",&[&revision,&token,&message]).await.map_err(|e|e.to_string())?;
                return Err(error);
            }
        }
        Ok(())
    }

    async fn refresh_product_page(
        &self,
        pool: &Pool,
        cursor: Option<Value>,
        snapshot: &crate::service_products::RuleSet,
    ) -> Result<(Option<Value>, i64, i64, bool), String> {
        let size = self.inner.config.projection_page_size.clamp(1, 64);
        let mut query = json!({"size":size,"track_total_hits":false,
            "query":{"bool":{"filter":[{"term":{"kind":"service"}},{"exists":{"field":"execution_id"}}]}},
            "sort":[{"ip_address":"asc"},{"port":"asc"},{"observed_at":"asc"},{"observation_key":"asc"},{"execution_id":"asc"}]});
        if let Some(cursor) = &cursor {
            query["search_after"] = cursor.clone();
        }
        let result = self
            .scan_query(ScanQueryIndex::Observations, &query)
            .await?;
        let hits = result
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .ok_or("Product evidence search missing hits")?;
        let next = hits
            .last()
            .map(|h| {
                h.get("sort")
                    .cloned()
                    .ok_or("Product evidence missing sort")
            })
            .transpose()?
            .or_else(|| cursor.clone());
        if !hits.is_empty() && next == cursor {
            return Err("Product evidence cursor did not advance".into());
        }
        let mut contexts = BTreeMap::new();
        let mut body = String::new();
        let mut count = 0;
        let mut skipped = 0_i64;
        for hit in hits {
            let source = hit
                .get("_source")
                .ok_or("Product evidence missing source")?;
            let execution_key = source["execution_id"]
                .as_str()
                .ok_or("Product evidence invalid execution")?;
            if let std::collections::btree_map::Entry::Vacant(entry) =
                contexts.entry(execution_key.to_owned())
            {
                let connection = pool.get().await.map_err(|e| e.to_string())?;
                let row = connection
                    .query_opt(
                        "SELECT e.id,e.execution_id,t.task_id,t.user_id,t.task_source FROM scan_task_execution e JOIN scan_task t ON t.id=e.task_id WHERE e.execution_id=$1",
                        &[&execution_key],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let context = if let Some(row) = row {
                    let execution_id: i32 = row.get(0);
                    Some((
                        ScanBatchContext {
                            task_id: row.get("task_id"),
                            execution_id: row.get("execution_id"),
                            user_id: row.get("user_id"),
                            task_source: row.get("task_source"),
                            scanner_id: "product-rule-replay".into(),
                            scanner_name: None,
                            upload_id: "product-rule-replay".into(),
                            batch_index: 0,
                            is_final: true,
                        },
                        super::projection::load_projection_scopes(&connection, execution_id)
                            .await?,
                    ))
                } else {
                    None
                };
                entry.insert(context);
            }
            let Some((context, (api_client_id, publish_global))) = &contexts[execution_key] else {
                skipped += 1;
                continue;
            };
            if source
                .get("data")
                .is_none_or(|data| data["schema_version"] != 2 || !data["evidence"].is_array())
            {
                skipped += 1;
                continue;
            }
            let id = hit["_id"].as_str().ok_or("Product evidence missing ID")?;
            let index = hit["_index"]
                .as_str()
                .ok_or("Product evidence missing index")?;
            let ip = source["ip_address"]
                .as_str()
                .ok_or("Product evidence missing IP")?;
            let port = source["port"]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("Product evidence invalid port")?;
            let at = source["observed_at"]
                .as_i64()
                .ok_or("Product evidence missing time")?;
            let reference = service_evidence_reference(context, id, at, Some(index));
            let products = crate::service_products::infer_with_rules(
                source.get("data"),
                at,
                Some(reference.clone()),
                snapshot,
            );
            let legacy = self
                .web_legacy_evidence_is_unique(
                    context.user_id,
                    ip,
                    port,
                    endpoint_protocol(source),
                    at,
                    id,
                )
                .await?;
            let params = json!({"reference":reference,"observed_at":at,"allow_legacy":legacy,"user_id":context.user_id,"service":source["service"],"banner":source["banner"],"products":products.products,"identification":products.product_identification});
            let mut targets = vec![(
                self.inner.config.execution_endpoint_index.as_str(),
                sha256_hex(
                    format!(
                        "{}\0{ip}\0{port}\0{}",
                        context.execution_id,
                        endpoint_protocol(source)
                    )
                    .as_bytes(),
                ),
            )];
            for (scope, scope_id) in
                super::projection::asset_scopes(context.user_id, *api_client_id, *publish_global)
            {
                targets.push((
                    self.inner.config.current_endpoint_index.as_str(),
                    sha256_hex(
                        format!(
                            "{scope}\0{scope_id}\0{ip}\0{port}\0{}",
                            endpoint_protocol(source)
                        )
                        .as_bytes(),
                    ),
                ));
            }
            for (index, id) in targets {
                body.push_str(
                    &json!({"update":{"_index":index,"_id":id,"retry_on_conflict":5}}).to_string(),
                );
                body.push('\n');
                body.push_str(
                    &json!({"script":{"lang":"painless","source":UPDATE_PRODUCTS,"params":params}})
                        .to_string(),
                );
                body.push('\n');
                count += 1;
            }
        }
        if count > 0 {
            let response = self
                .send_bulk_with_retry(
                    &format!(
                        "/_bulk?wait_for_active_shards={}",
                        self.inner.config.write_wait_for_active_shards
                    ),
                    &body,
                    false,
                )
                .await?;
            let items = response["items"]
                .as_array()
                .ok_or("Product bulk response missing items")?;
            if items.len() != count
                || items.iter().any(|item| {
                    let status = item.pointer("/update/status").and_then(Value::as_u64);
                    let deleted = status == Some(404)
                        && item.pointer("/update/error/type").and_then(Value::as_str)
                            == Some("document_missing_exception");
                    !deleted && status.is_none_or(|s| !(200..300).contains(&s))
                })
            {
                return Err("Product bulk update failed or incomplete".into());
            }
        }
        Ok((next, hits.len() as i64, skipped, hits.len() < size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL and local HTTP sockets"]
    async fn product_backfill_reads_uuid_execution_keys_and_preserves_page_snapshots() {
        let (pool, schema) = super::super::storage_tests::isolated_pool_with_size(4).await;
        super::super::storage_tests::seed_execution(&pool).await;
        let fixture = super::super::storage_tests::EsFixture::start();
        let service = ElasticsearchService::new(ElasticsearchConfig {
            url: fixture.url.clone(),
            projection_page_size: 2,
            bulk_max_retries: 0,
            ..Default::default()
        })
        .unwrap();
        service.open_api_test_ready();
        let snapshot = crate::service_products::rules_snapshot();
        let hit = json!({"_index":"observations-test","_id":"service-one","sort":["192.0.2.1",443,1000,"key","execution"],"_source":{"execution_id":"execution","kind":"service","ip_address":"192.0.2.1","port":443,"protocol":"tcp","service":"https","observed_at":1000,"data":{"schema_version":2,"evidence":[]}}});
        fixture.state.lock().unwrap().search_responses = [
            json!({"hits":{"hits":[hit]},"_shards":{"failed":0}}),
            json!({"hits":{"hits":[]},"_shards":{"failed":0}}),
        ]
        .into();
        let (cursor, processed, skipped, done) = service
            .refresh_product_page(&pool, None, &snapshot)
            .await
            .unwrap();
        assert!(cursor.is_some());
        assert_eq!(processed, 1);
        assert_eq!(skipped, 0);
        assert!(done);
        {
            let state = fixture.state.lock().unwrap();
            let writes: Vec<_> = state
                .requests
                .iter()
                .filter(|r| r.starts_with("POST /_bulk"))
                .collect();
            assert_eq!(writes.len(), 1);
            assert!(state.query_bodies.iter().any(|(_, q)| {
                q["sort"]
                    .as_array()
                    .is_some_and(|s| s.last() == Some(&json!({"execution_id":"asc"})))
            }));
        }
        pool.get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires real ES via OS_TEST_ELASTICSEARCH_URL"]
    async fn live_product_updates_guard_identity_version_and_preserve_mining() {
        let service = ElasticsearchService::new(
            super::super::storage_tests::live_test_elasticsearch_config(),
        )
        .unwrap();
        let index = format!("nm-test-rule-publish-{}", Uuid::new_v4().simple());
        let run=async {
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::PUT,&format!("/{index}"),|r|r.json(&json!({"settings":{"number_of_replicas":0},"mappings":{"dynamic":false}}))).await?;
            let base=json!({"service_observation_ref":{"id":"obs-one"},"service_observed_at_ms":1000,
                "product_identification":{"ruleset_revision":10,"evaluator_revision":7,"xmrig_attempt":{"status":"matched"}},
                "products":[{"id":"old_c2","category":"c2"},{"id":"xmrig","category":"mining_software","assessment":"identified"}],
                "os":{"family":"linux"},"web":{"status":"identified"},"data":{"immutable":true}});
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::PUT,&format!("/{index}/_doc/endpoint"),|r|r.json(&base)).await?;
            let mut params=json!({"reference":{"id":"obs-one"},"observed_at":1000,"allow_legacy":false,"products":[{"id":"new_c2","category":"c2","assessment":"suspected"}],"identification":{"ruleset_revision":11,"evaluator_revision":7,"status":"suspected","jarm":{"fingerprint":"a".repeat(62)}}});
            let update=|params:&Value|json!({"script":{"lang":"painless","source":UPDATE_PRODUCTS,"params":params}});
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&format!("/{index}/_update/endpoint"),|r|r.json(&update(&params))).await?;
            let endpoint_path=format!("/{index}/_doc/endpoint");
            let get=||service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&endpoint_path,|r|r);
            let current=get().await?;
            assert_eq!(current["_source"]["products"][0]["id"],"new_c2");
            assert_eq!(current["_source"]["products"][1]["id"],"xmrig");
            assert_eq!(current["_source"]["product_identification"]["xmrig_attempt"]["status"],"matched");
            assert_eq!(current["_source"]["os"],base["os"]);assert_eq!(current["_source"]["web"],base["web"]);assert_eq!(current["_source"]["data"],base["data"]);
            params["identification"]["ruleset_revision"]=json!(10);
            params["products"]=json!([]);
            let result=service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&format!("/{index}/_update/endpoint"),|r|r.json(&update(&params))).await?;
            assert_eq!(result["result"],"noop");
            params["identification"]["ruleset_revision"]=json!(12);params["reference"]["id"]=json!("other-observation");
            let result=service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&format!("/{index}/_update/endpoint"),|r|r.json(&update(&params))).await?;
            assert_eq!(result["result"],"noop");
            params["reference"]["id"]=json!("obs-one");
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&format!("/{index}/_update/endpoint"),|r|r.json(&update(&params))).await?;
            let current=get().await?;
            assert_eq!(current["_source"]["products"].as_array().unwrap().len(),1);
            assert_eq!(current["_source"]["products"][0]["id"],"xmrig");
            assert_eq!(current["_source"]["product_identification"]["status"],"identified");
            Ok::<_,String>(())
        }.await;
        let cleanup = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{index}"),
                |r| r,
            )
            .await;
        run.unwrap();
        cleanup.unwrap();
    }
}
