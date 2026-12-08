use super::*;
use std::net::IpAddr;

impl ElasticsearchService {
    /// Reverse lookup of the current DNS projection, batched for the IPs in a visible result page.
    pub(crate) async fn associated_domains<'a>(
        &self,
        pool: &Pool,
        addresses: impl IntoIterator<Item = &'a str>,
        owner: Option<i32>,
        limit: usize,
    ) -> Result<BTreeMap<IpAddr, Vec<String>>, String> {
        let ips: BTreeSet<IpAddr> = addresses
            .into_iter()
            .filter_map(|address| address.parse().ok())
            .collect();
        if ips.is_empty() {
            return Ok(BTreeMap::new());
        }
        let response = self
            .send_json_request(
                ElasticsearchOperation::DomainFilter,
                Method::POST,
                &format!(
                    "/{}/_search?{SCAN_INDEX_OPTIONS}",
                    self.inner.config.dns_record_index
                ),
                |request| {
                    request
                        .timeout(Duration::from_millis(600))
                        .json(&lookup_query(&ips, limit))
                },
            )
            .await?;
        validate_scan_search_response(&response)?;
        let records = read_records(&response);
        let owned_tasks = if let Some(owner) = owner {
            // The current DNS projection stores task provenance rather than owner IDs.
            // Verify ownership before exposing any hostname to a restricted viewer.
            let task_ids: Vec<&str> = records
                .values()
                .flatten()
                .filter_map(|(_, task_id)| *task_id)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut owned = BTreeSet::new();
            if !task_ids.is_empty() {
                let client = pool.get().await.map_err(|error| error.to_string())?;
                owned.extend(
                    client
                        .query(
                            "SELECT task_id FROM scan_task WHERE user_id=$1 AND task_id=ANY($2)",
                            &[&owner, &task_ids],
                        )
                        .await
                        .map_err(|error| error.to_string())?
                        .iter()
                        .map(|row| row.get::<_, String>(0)),
                );
            }
            Some(owned)
        } else {
            None
        };
        Ok(visible_names(records, owned_tasks.as_ref(), limit))
    }
}

fn lookup_query(ips: &BTreeSet<IpAddr>, limit: usize) -> Value {
    let buckets: BTreeMap<String, Value> = ips
        .iter()
        .map(|ip| (ip.to_string(), json!({"term": {"ip": ip}})))
        .collect();
    json!({
        "size": 0, "track_total_hits": false,
        "query": {"bool": {"filter": [
            {"term": {"tenant_id": "default"}}, {"term": {"state": "active"}},
            {"terms": {"record_type": ["A", "AAAA"]}}, {"terms": {"ip": ips}}
        ]}},
        "aggs": {"addresses": {"filters": {"filters": buckets}, "aggs": {
            "domains": {"top_hits": {
                "size": (limit * 3).min(100), "_source": ["domain", "last_task_id"],
                "sort": [{"last_seen_ms": "desc"}, {"domain": "asc"}]
            }}
        }}}
    })
}

type DomainRecords<'a> = BTreeMap<IpAddr, Vec<(&'a str, Option<&'a str>)>>;

fn read_records(response: &Value) -> DomainRecords<'_> {
    response
        .pointer("/aggregations/addresses/buckets")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(ip, bucket)| {
            let address = ip.parse().ok()?;
            let records = bucket.pointer("/domains/hits/hits")?.as_array()?;
            Some((
                address,
                records
                    .iter()
                    .filter_map(|record| {
                        let source = record.get("_source")?;
                        Some((source["domain"].as_str()?, source["last_task_id"].as_str()))
                    })
                    .collect(),
            ))
        })
        .collect()
}

fn visible_names(
    records: DomainRecords<'_>,
    owned_tasks: Option<&BTreeSet<String>>,
    limit: usize,
) -> BTreeMap<IpAddr, Vec<String>> {
    records
        .into_iter()
        .map(|(ip, records)| {
            let mut seen = BTreeSet::new();
            let names = records
                .into_iter()
                .filter(|(_, task)| {
                    owned_tasks.is_none_or(|owned| task.is_some_and(|id| owned.contains(id)))
                })
                .filter_map(|(domain, _)| crate::dns::canonical_domain(domain).ok())
                .filter(|domain| domain.parse::<IpAddr>().is_err() && seen.insert(domain.clone()))
                .take(limit)
                .collect();
            (ip, names)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_names_are_scoped_deduplicated_and_bounded_per_ip() {
        let response = json!({"aggregations": {"addresses": {"buckets": {
            "192.0.2.1": {"domains": {"hits": {"hits": [
                {"_source": {"domain": "private.example.com", "last_task_id": "other"}},
                {"_source": {"domain": "Old.Example.com."}},
                {"_source": {"domain": "EXAMPLE.com.", "last_task_id": "mine"}},
                {"_source": {"domain": "example.com", "last_task_id": "mine"}},
                {"_source": {"domain": "api.example.com", "last_task_id": "mine"}}
            ]}}},
            "2001:db8::1": {"domains": {"hits": {"hits": [
                {"_source": {"domain": "ipv6.example.com", "last_task_id": "mine"}}
            ]}}}
        }}}});
        let owned = BTreeSet::from(["mine".into()]);
        let addresses = visible_names(read_records(&response), Some(&owned), 2);
        assert_eq!(
            addresses[&"192.0.2.1".parse::<IpAddr>().unwrap()],
            ["example.com", "api.example.com"]
        );
        assert_eq!(
            addresses[&"2001:db8::1".parse::<IpAddr>().unwrap()],
            ["ipv6.example.com"]
        );
        let addresses = visible_names(read_records(&response), None, 1);
        assert_eq!(
            addresses[&"192.0.2.1".parse::<IpAddr>().unwrap()],
            ["private.example.com"]
        );
    }

    #[tokio::test]
    #[ignore = "requires isolated STORAGE_TEST_DATABASE_URL and STORAGE_TEST_CONFIG_PATH"]
    async fn live_associated_domains_use_active_address_records_and_task_ownership() {
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task.await.unwrap() });
        let schema = format!("asset_domains_{}", Uuid::new_v4().simple());
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        connection.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            connection,
            tokio_postgres::NoTls,
        ))
        .build()
        .unwrap();
        let config_path = std::env::var("STORAGE_TEST_CONFIG_PATH").unwrap();
        let mut config = crate::config::Config::from_file(config_path).elasticsearch;
        let index = format!("nm-test-associated-domains-{}", Uuid::new_v4().simple());
        config.dns_record_index.clone_from(&index);
        let service = ElasticsearchService::new(config).unwrap();
        let result = tokio::spawn({
            let index = index.clone();
            let service = service.clone();
            async move {
                pool.get().await.unwrap().batch_execute(
                    "CREATE TABLE scan_task (task_id VARCHAR(36) PRIMARY KEY, user_id INT NOT NULL);
                     INSERT INTO scan_task VALUES ('mine', 7), ('other', 8);",
                ).await.unwrap();
                service.ensure_named_index(&index, &dns_record_index_definition(0)).await.unwrap();
                for (id, domain, ip, kind, state, task) in [
                    (1, "own.example.com", "192.0.2.1", "A", "active", "mine"),
                    (2, "other.example.com", "192.0.2.1", "A", "active", "other"),
                    (3, "retired.example.com", "192.0.2.1", "A", "expired", "mine"),
                    (4, "v6.example.com", "2001:db8::1", "AAAA", "active", "mine"),
                ] {
                    let record = json!({"tenant_id": "default", "domain": domain, "ip": ip,
                        "record_type": kind, "state": state, "last_seen_ms": id, "last_task_id": task});
                    service.send_json_request(ElasticsearchOperation::BulkWrite, Method::PUT,
                        &format!("/{index}/_doc/{id}?refresh=true"), |request| request.json(&record),
                    ).await.unwrap();
                }
                let addresses = ["192.0.2.1", "2001:0db8::1", "192.0.2.1"];
                let own = service.associated_domains(&pool, addresses, Some(7), 8).await.unwrap();
                assert_eq!(own[&"192.0.2.1".parse::<IpAddr>().unwrap()], ["own.example.com"]);
                assert_eq!(own[&"2001:db8::1".parse::<IpAddr>().unwrap()], ["v6.example.com"]);
                let all = service.associated_domains(&pool, addresses, None, 8).await.unwrap();
                assert_eq!(all[&"192.0.2.1".parse::<IpAddr>().unwrap()], ["other.example.com", "own.example.com"]);

                let mut es_took_ms = 0;
                let ip_filter = json!({"term": {"ip": "192.0.2.1"}});
                let (filter, dns_elapsed) = service.resolve_search_filter("user", 7, ip_filter.clone(), &mut es_took_ms).await.unwrap();
                assert_eq!(filter, ip_filter);
                assert_eq!(dns_elapsed, Duration::ZERO);

                let domain_filter = json!({"network_mapping_domain": {"operator": "eq", "values": ["own.example.com"]}});
                let (filter, dns_elapsed) = service.resolve_search_filter("user", 7, domain_filter, &mut es_took_ms).await.unwrap();
                assert_eq!(filter, json!({"terms": {"ip": ["192.0.2.1"]}}));
                assert!(!dns_elapsed.is_zero());

                for (domain, kind, ip, target) in [
                    ("suffix.example.test", "A", Some("192.0.2.2"), None),
                    ("api.suffix.example.test", "AAAA", Some("2001:db8::2"), None),
                    ("alias.suffix.example.test", "CNAME", None, Some("edge.cdn.test")),
                    ("edge.cdn.test", "A", Some("192.0.2.3"), None),
                    ("child.edge.cdn.test", "A", Some("192.0.2.4"), None),
                    ("notsuffix.example.test", "A", Some("192.0.2.5"), None),
                    ("suffix.example.test.other.test", "A", Some("192.0.2.6"), None),
                ] {
                    let record = json!({"tenant_id": "default", "state": "active", "domain": domain,
                        "record_type": kind, "ip": ip, "target_domain": target});
                    service.send_json_request(ElasticsearchOperation::BulkWrite, Method::PUT,
                        &format!("/{index}/_doc/{domain}?refresh=true"), |request| request.json(&record),
                    ).await.unwrap();
                }
                for operator in ["suffix", "not_suffix"] {
                    let marker = json!({"network_mapping_domain": {"operator": operator, "values": ["suffix.example.test"]}});
                    let (filter, _) = service.resolve_search_filter("user", 7, marker, &mut es_took_ms).await.unwrap();
                    let positive = json!({"terms": {"ip": ["192.0.2.2", "192.0.2.3", "2001:db8::2"]}});
                    let expected = if operator == "suffix" { positive } else { json!({"bool": {"must_not": [positive]}}) };
                    assert_eq!(filter, expected);
                }
            }
        }).await;
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        let _ = service
            .send_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{index}"),
                |request| request,
            )
            .await;
        result.unwrap();
    }
}
