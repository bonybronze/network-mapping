//! Explicit local benchmark; seed only synthetic data with the companion procedure.
use super::*;

fn job(number: usize) -> WebJob {
    WebJob {
        execution_id: number as i32,
        token: Uuid::new_v4(),
        attempts: 1,
        cursor: None,
        api_client_id: None,
        publish_global: true,
        context: ScanBatchContext {
            task_id: format!("bench-task-{number}"),
            execution_id: format!("bench-job-{number}"),
            user_id: 1,
            task_source: "manual".into(),
            scanner_id: "bench-scanner".into(),
            scanner_name: None,
            upload_id: "bench-upload".into(),
            batch_index: 0,
            is_final: true,
        },
    }
}

async fn metrics(service: &ElasticsearchService) -> Value {
    let value = service.send_json_request(ElasticsearchOperation::IndexAdmin, Method::GET,
        "/_nodes/stats/process,jvm?filter_path=nodes.*.process.cpu.total_in_millis,nodes.*.jvm.mem.heap_used_in_bytes",
        |r| r).await.unwrap();
    let nodes = value["nodes"].as_object().unwrap();
    // Node process stats are cached and can report zero for a short phase.
    // Read the disposable container's monotonic cgroup CPU counter instead.
    let path = std::env::var("NM_HEALTH_BENCH_CPU_STAT").expect("local container cpu.stat path");
    assert!(path.starts_with("/sys/fs/cgroup/") && path.ends_with("/cpu.stat"));
    let counters = std::fs::read_to_string(path).unwrap();
    let usage: u64 = counters
        .lines()
        .find_map(|line| line.strip_prefix("usage_usec "))
        .unwrap()
        .parse()
        .unwrap();
    json!({"cpu_ms":usage / 1000,
        "heap_bytes":nodes.values().map(|n| n["jvm"]["mem"]["heap_used_in_bytes"].as_u64().unwrap()).sum::<u64>()})
}

#[tokio::test]
#[ignore = "explicit synthetic benchmark on disposable local ES; see docs/health-alert-performance.md"]
async fn benchmark_web_page_end_to_end() {
    let prefix = std::env::var("NM_HEALTH_BENCH_PREFIX").expect("seeded disposable prefix");
    assert!(prefix.starts_with("nm-health-bench-"));
    assert!(
        prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    );
    let service = ElasticsearchService::new(ElasticsearchConfig {
        url: "http://127.0.0.1:19200".into(),
        observation_index_prefix: format!("{prefix}-observations"),
        execution_endpoint_index: format!("{prefix}-execution"),
        current_endpoint_index: format!("{prefix}-current"),
        projection_page_size: 64,
        bulk_max_retries: 0,
        ..Default::default()
    })
    .unwrap();
    service.open_api_test_ready();
    for (mode, count, parallel) in [
        ("cache_cleared", 1, 1),
        ("warm", 10, 1),
        ("concurrent", 5, 4),
    ] {
        if mode == "cache_cleared" {
            service
                .send_json_request(
                    ElasticsearchOperation::IndexAdmin,
                    Method::POST,
                    &format!("/{prefix}-*/_cache/clear"),
                    |r| r,
                )
                .await
                .unwrap();
        }
        let before = metrics(&service).await;
        let mut elapsed = Vec::new();
        for _ in 0..count {
            let started = std::time::Instant::now();
            if parallel == 1 {
                let (cursor, done) = service
                    .enrich_web_page(&job(0), crate::limits::DEFAULT_EXCERPT_BYTES)
                    .await
                    .unwrap();
                assert!(cursor.is_some() && !done);
            } else {
                let jobs = (0..parallel).map(job).collect::<Vec<_>>();
                let results =
                    futures_util::future::join_all(jobs.iter().map(|job| {
                        service.enrich_web_page(job, crate::limits::DEFAULT_EXCERPT_BYTES)
                    }))
                    .await;
                assert!(results.iter().all(|r| {
                    r.as_ref()
                        .is_ok_and(|(cursor, done)| cursor.is_some() && !done)
                }));
            }
            elapsed.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        let after = metrics(&service).await;
        println!(
            "WEB_BENCH {}",
            json!({"mode":mode,"iterations":count,"parallel":parallel,
            "page_observations":64,"round_ms":elapsed,
            "es_cpu_ms":after["cpu_ms"].as_u64().unwrap()-before["cpu_ms"].as_u64().unwrap(),
            "heap_before_bytes":before["heap_bytes"],"heap_after_bytes":after["heap_bytes"]})
        );
    }
}
