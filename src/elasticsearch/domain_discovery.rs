//! Bounded immutable discovery snapshots, separate from DNS resource records.
use super::*;
use crate::domain_discovery::Evidence;
impl ElasticsearchService {
    fn discovery_index(&self) -> String {
        format!("{}-discovery-v1", self.inner.config.dns_record_index)
    }
    pub(crate) async fn discovery_write(
        &self,
        id: Uuid,
        owner: i32,
        attempt: i64,
        evidence: &Evidence,
    ) -> Result<(), String> {
        if !self.enabled() {
            return Err("discovery storage unavailable".into());
        }
        let index = self.discovery_index();
        self.ensure_named_index(&index,&json!({"settings":{"number_of_replicas":self.inner.config.scan_number_of_replicas},"mappings":{"dynamic":"strict","properties":{
            "owner_id":{"type":"integer"},"seed":{"type":"keyword"},"names":{"type":"keyword"},"fetched_at":{"type":"date"},"evidence":{"type":"object","enabled":false}
        }}})).await?;
        let doc = json!({"owner_id":owner,"seed":evidence.seed,"names":evidence.candidates.iter().map(|c|&c.name).collect::<Vec<_>>(),"fetched_at":evidence.fetched_at,"evidence":evidence});
        self.send_json_request(
            ElasticsearchOperation::BulkWrite,
            Method::PUT,
            &format!(
                "/{index}/_doc/{id}?refresh=wait_for&version={attempt}&version_type=external_gte"
            ),
            |r| r.json(&doc),
        )
        .await
        .map(|_| ())
    }
    pub(crate) async fn discovery_read(&self, id: Uuid, owner: i32) -> Result<Evidence, String> {
        let mut doc = self
            .send_json_request(
                ElasticsearchOperation::DomainFilter,
                Method::GET,
                &format!("/{}/_doc/{id}", self.discovery_index()),
                |r| r,
            )
            .await?;
        if doc.pointer("/_source/owner_id").and_then(Value::as_i64) != Some(i64::from(owner)) {
            return Err("not found".into());
        }
        serde_json::from_value(doc["_source"]["evidence"].take())
            .map_err(|_| "invalid discovery evidence".into())
    }
    pub(crate) async fn discovery_relations(
        &self,
        owner: i32,
        domain: &str,
    ) -> Result<Value, String> {
        let result=self.send_json_request(ElasticsearchOperation::DomainFilter,Method::POST,&format!("/{}/_search?ignore_unavailable=true",self.discovery_index()),|r|r.json(&json!({"size":20,"_source":false,"track_total_hits":true,"sort":[{"fetched_at":"desc"}],"query":{"bool":{"filter":[{"term":{"owner_id":owner}}],"should":[{"term":{"names":domain}},{"term":{"seed":domain}},{"wildcard":{"names":format!("*.{domain}")}}],"minimum_should_match":1}}}))).await?;
        validate_scan_search_response(&result)?;
        Ok(result)
    }

    pub(crate) async fn automatic_inventory_domains(
        &self,
        rule: &Value,
        limit: usize,
    ) -> Result<(Vec<String>, bool), String> {
        let networks = rule["authorized_cidrs"]
            .as_array()
            .filter(|networks| !networks.is_empty())
            .ok_or("inventory discovery has no authorized networks")?;
        let network_filters = networks
            .iter()
            .map(|network| json!({"term":{"ip":network}}))
            .collect::<Vec<_>>();
        let view = rule["resolver_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .unwrap_or("system")
            .to_ascii_lowercase();
        let exclude = rule["excluded_domains"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .flat_map(|name| {
                [
                    json!({"term":{"domain":name}}),
                    json!({"wildcard":{"domain":format!("*.{name}")}}),
                ]
            })
            .collect::<Vec<_>>();
        let query = json!({
            "size":0,
            "track_total_hits":false,
            "query":{"bool":{"filter":[
                {"term":{"tenant_id":"default"}},
                {"term":{"state":"active"}},
                {"term":{"dns_view_id":view}},
                {"terms":{"record_type":["A","AAAA"]}},
                {"bool":{"should":network_filters,"minimum_should_match":1}}
            ],"must_not":exclude}},
            "aggs":{"domains":{"composite":{"size":1000,"sources":[{"name":{"terms":{"field":"domain"}}}]}}}
        });
        self.record_domains(query, limit).await
    }

    /// Enumerates distinct `domain` values of current DNS records matching a
    /// composite-aggregation query, bounded by `limit` (true = truncated).
    pub(crate) async fn record_domains(
        &self,
        query: Value,
        limit: usize,
    ) -> Result<(Vec<String>, bool), String> {
        let point_in_time = self
            .send_json_request(
                ElasticsearchOperation::DomainFilter,
                Method::POST,
                &format!(
                    "/{}/_pit?keep_alive=45s&allow_partial_search_results=false",
                    self.inner.config.dns_record_index
                ),
                |request| request,
            )
            .await?;
        validate_scan_search_response(&point_in_time)?;
        let mut pit_id = point_in_time["id"]
            .as_str()
            .ok_or("inventory PIT missing id")?
            .to_owned();
        let domains = tokio::time::timeout(
            Duration::from_secs(100),
            self.inventory_pages(query, &mut pit_id, limit),
        )
        .await;
        // Expiry also releases the PIT if the worker is cancelled during cleanup.
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            self.send_json_request(
                ElasticsearchOperation::DomainFilter,
                Method::DELETE,
                "/_pit",
                |request| request.json(&json!({"id":pit_id})),
            ),
        )
        .await;
        domains.map_err(|_| "inventory domain pagination timed out".to_owned())?
    }

    async fn inventory_pages(
        &self,
        mut query: Value,
        pit_id: &mut String,
        limit: usize,
    ) -> Result<(Vec<String>, bool), String> {
        let mut domains = std::collections::BTreeSet::new();
        let mut truncated = false;
        let last_page = limit.div_ceil(1000) + 1;
        // Bound work even when malformed historical keys fail canonicalization.
        for page in 0..=last_page {
            query["pit"] = json!({"id":pit_id,"keep_alive":"45s"});
            let result = self
                .send_json_request(
                    ElasticsearchOperation::DomainFilter,
                    Method::POST,
                    "/_search?allow_partial_search_results=false",
                    |request| request.json(&query),
                )
                .await?;
            if let Some(latest_id) = result["pit_id"].as_str() {
                latest_id.clone_into(pit_id);
            }
            validate_scan_search_response(&result)?;
            let matches = result
                .pointer("/aggregations/domains/buckets")
                .and_then(Value::as_array)
                .ok_or("inventory domain aggregation is missing")?;
            for name in matches
                .iter()
                .filter_map(|bucket| bucket.pointer("/key/name").and_then(Value::as_str))
                .filter_map(|name| crate::dns::canonical_scan_domain(name).ok())
            {
                if domains.len() == limit && !domains.contains(&name) {
                    return Ok((domains.into_iter().collect(), true));
                }
                domains.insert(name);
            }
            let Some(after) = result
                .pointer("/aggregations/domains/after_key")
                .filter(|_| !matches.is_empty())
            else {
                break;
            };
            let cursor = &mut query["aggs"]["domains"]["composite"]["after"];
            if *cursor == *after {
                return Err("inventory domain cursor did not advance".into());
            }
            *cursor = after.clone();
            truncated = page == last_page;
        }
        Ok((domains.into_iter().collect(), truncated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires disposable ES_INVENTORY_TEST_URL"]
    async fn inventory_enumeration_scopes_active_records_and_exclusions() {
        let index = format!("nm-test-domain-inventory-{}", Uuid::new_v4().simple());
        let service = ElasticsearchService::new(ElasticsearchConfig {
            enabled: true,
            url: std::env::var("ES_INVENTORY_TEST_URL").unwrap(),
            dns_record_index: index.clone(),
            ..Default::default()
        })
        .unwrap();
        service
            .ensure_named_index(&index, &dns_record_index_definition(0))
            .await
            .unwrap();
        let records = [
            (
                "visible.example.net",
                "192.0.2.10",
                "A",
                "default",
                "system",
                "active",
            ),
            (
                "visible.example.net",
                "192.0.2.11",
                "A",
                "default",
                "system",
                "active",
            ),
            (
                "dual.example.net",
                "2001:db8::1",
                "AAAA",
                "default",
                "system",
                "active",
            ),
            (
                "private.example.net",
                "192.0.2.12",
                "A",
                "default",
                "system",
                "active",
            ),
            (
                "a.private.example.net",
                "192.0.2.12",
                "A",
                "default",
                "system",
                "active",
            ),
            (
                "notprivate.example.net",
                "192.0.2.12",
                "A",
                "default",
                "system",
                "active",
            ),
            (
                "outside.example.net",
                "198.51.100.4",
                "A",
                "default",
                "system",
                "active",
            ),
            (
                "tenant.example.net",
                "192.0.2.12",
                "A",
                "separate",
                "system",
                "active",
            ),
            (
                "inactive.example.net",
                "192.0.2.12",
                "A",
                "default",
                "system",
                "stale",
            ),
            (
                "site.example.net",
                "192.0.2.12",
                "A",
                "default",
                "internal",
                "active",
            ),
        ];
        for (id, (domain, ip, kind, tenant, view, state)) in records.into_iter().enumerate() {
            service
                .send_json_request(
                    ElasticsearchOperation::BulkWrite,
                    Method::PUT,
                    &format!("/{index}/_doc/{id}?refresh=true"),
                    |request| {
                        request.json(&json!({"domain":domain,"ip":ip,"record_type":kind,
                    "tenant_id":tenant,"dns_view_id":view,"state":state}))
                    },
                )
                .await
                .unwrap();
        }
        let mut rule = json!({
            "authorized_cidrs":["192.0.2.0/24","2001:db8::/32"],
            "excluded_domains":["private.example.net"],
        });
        let (domains, truncated) = service
            .automatic_inventory_domains(&rule, crate::limits::Limits::default().discovery_names)
            .await
            .unwrap();
        assert_eq!(
            domains,
            [
                "dual.example.net",
                "notprivate.example.net",
                "visible.example.net"
            ]
        );
        assert!(!truncated);
        rule["resolver_id"] = json!("internal");
        let (domains, _) = service
            .automatic_inventory_domains(&rule, crate::limits::Limits::default().discovery_names)
            .await
            .unwrap();
        assert_eq!(domains, ["site.example.net"]);
        service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{index}"),
                |request| request,
            )
            .await
            .unwrap();
    }
}
