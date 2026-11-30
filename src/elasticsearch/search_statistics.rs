use super::{
    ElasticsearchOperation, ElasticsearchService, Method, Value, asset_search_scope, json,
    scoped_asset_query, validate_scan_search_response,
};
use serde::{Deserialize, Serialize};

const TOP_LIMIT: usize = 10;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SearchStatisticsGroup {
    Service,
    Port,
    Protocol,
    Country,
}

impl SearchStatisticsGroup {
    fn field(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Port => "port",
            Self::Protocol => "protocol",
            Self::Country => "country_code",
        }
    }
}

#[derive(Serialize)]
pub(super) struct SearchStatisticsBucket {
    key: String,
    count: u64,
}

#[derive(Serialize)]
pub(crate) struct SearchStatistics {
    total: u64,
    buckets: Vec<SearchStatisticsBucket>,
    missing_count: u64,
    count_error_upper_bound: u64,
}

impl ElasticsearchService {
    pub(crate) async fn search_statistics(
        &self,
        role: i32,
        user_id: i32,
        filter: Value,
        group_by: SearchStatisticsGroup,
    ) -> Result<SearchStatistics, String> {
        if !self.can_read() {
            return Err("Elasticsearch 搜索读路径尚未就绪".to_owned());
        }
        let (scope_type, scope_id) = asset_search_scope(role, user_id);
        let mut took_ms = 0;
        let filter = self
            .resolve_search_filter(scope_type, scope_id, filter, &mut took_ms)
            .await?;
        let body = request_body(scope_type, scope_id, filter, group_by);
        let index = &self.inner.config.current_endpoint_index;
        let result = self
            .send_json_request(
                ElasticsearchOperation::AssetSearch,
                Method::POST,
                &format!("{index}/_search"),
                |request| request.json(&body),
            )
            .await?;
        let statistics = parse_response(&result)?;
        self.mark_success();
        Ok(statistics)
    }
}

fn request_body(
    scope_type: &str,
    scope_id: i32,
    filter: Value,
    group_by: SearchStatisticsGroup,
) -> Value {
    let field = group_by.field();
    json!({
        "size": 0,
        "track_total_hits": true,
        "query": scoped_asset_query(scope_type, scope_id, filter),
        "aggs": {
            "groups": {"terms": {"field": field, "size": TOP_LIMIT, "shard_size": 100}},
            "missing": {"missing": {"field": field}}
        }
    })
}

fn parse_response(result: &Value) -> Result<SearchStatistics, String> {
    validate_scan_search_response(result)?;
    let invalid = || "Elasticsearch 返回了无效的搜索统计数据".to_owned();
    if result
        .pointer("/hits/total/relation")
        .and_then(Value::as_str)
        != Some("eq")
    {
        return Err(invalid());
    }
    let total = result
        .pointer("/hits/total/value")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let missing_count = result
        .pointer("/aggregations/missing/doc_count")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let count_error_upper_bound = result
        .pointer("/aggregations/groups/doc_count_error_upper_bound")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let buckets = result
        .pointer("/aggregations/groups/buckets")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let buckets = buckets
        .iter()
        .map(|bucket| {
            let key = match &bucket["key"] {
                Value::String(key) => key.clone(),
                Value::Number(key) if key.is_u64() => key.to_string(),
                _ => return Err(invalid()),
            };
            let count = bucket["doc_count"].as_u64().ok_or_else(invalid)?;
            Ok(SearchStatisticsBucket { key, count })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(SearchStatistics {
        total,
        buckets,
        missing_count,
        count_error_upper_bound,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_query_applies_scope_and_uses_only_whitelisted_aggregation_fields() {
        let filter = json!({"term": {"port": 443}});
        let body = request_body("user", 7, filter.clone(), SearchStatisticsGroup::Country);
        assert_eq!(
            body["query"]["bool"]["filter"],
            json!([
                {"term": {"scope_type": "user"}},
                {"term": {"scope_id": 7}},
                filter
            ])
        );
        assert_eq!(body["size"], 0);
        assert_eq!(body["track_total_hits"], true);
        assert_eq!(body["aggs"]["groups"]["terms"]["field"], "country_code");
        assert_eq!(body["aggs"]["groups"]["terms"]["size"], TOP_LIMIT);
        assert_eq!(body["aggs"]["missing"]["missing"]["field"], "country_code");
        assert!(serde_json::from_value::<SearchStatisticsGroup>(json!("banner")).is_err());
    }

    #[test]
    fn statistics_response_preserves_totals_and_rejects_partial_results() {
        let mut response = json!({
            "timed_out": false, "_shards": {"failed": 0},
            "hits": {"total": {"value": 12345, "relation": "eq"}},
            "aggregations": {
                "groups": {"doc_count_error_upper_bound": 2, "buckets": [{"key": 443, "doc_count": 11}]},
                "missing": {"doc_count": 4}
            }
        });
        let statistics = parse_response(&response).expect("complete response");
        assert_eq!(statistics.total, 12345);
        assert_eq!(statistics.buckets[0].key, "443");
        assert_eq!(statistics.buckets[0].count, 11);
        assert_eq!(statistics.missing_count, 4);
        assert_eq!(statistics.count_error_upper_bound, 2);

        response["hits"]["total"]["relation"] = json!("gte");
        assert!(parse_response(&response).is_err());
        response["hits"]["total"]["relation"] = json!("eq");
        response["_shards"]["failed"] = json!(1);
        assert!(parse_response(&response).is_err());
        response["_shards"]["failed"] = json!(0);
        response["timed_out"] = json!(true);
        assert!(parse_response(&response).is_err());
    }
}
