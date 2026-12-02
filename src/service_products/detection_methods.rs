//! Collection metadata is separate from product attribution. JARM alone never
//! creates a product candidate or a malware assertion.
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Evidence, rules::JarmRule, service_fingerprint};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct DetectionMethod {
    pub id: String,
    pub name: String,
    /// Describes how scanner observations are acquired. Analysis is local.
    pub active_probe: bool,
    pub additional_probe: bool,
    pub observed: bool,
    /// Stable key; clients may translate it without parsing human prose.
    pub principle: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct JarmObservation {
    pub status: String,
    pub fingerprint: Option<String>,
    pub expected_probes: u64,
    pub attempted_probes: u64,
    pub completed_probes: u64,
    pub sni: Option<String>,
    pub field_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_sample: Option<JarmReference>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct JarmReference {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub custom: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap: Option<u32>,
}

struct HistoricalJarmSample {
    fingerprint: &'static str,
    id: &'static str,
    name: &'static str,
    source_url: &'static str,
    overlap: Option<u32>,
    corroborates: Option<(&'static str, &'static str)>,
}

const SALESFORCE_SAMPLE_SOURCE: &str =
    "https://github.com/salesforce/jarm#how-jarm-can-be-used-to-identify-malicious-servers";
const F5_SAMPLE_SOURCE: &str = "https://xc-www.f5.com/content/dam/f5-labs-v2/article/pdfs/2021-TLS-Telemetry-Report.pdf#page=36";
const PWC_SLIVER_SOURCE: &str = "https://www.pwc.com/gx/en/issues/cybersecurity/cyber-threat-intelligence/cyber-year-in-retrospect/pdf/2022-year-in-retrospect-report.pdf#page=56";

const HISTORICAL_JARM_SAMPLES: &[HistoricalJarmSample] = &[
    HistoricalJarmSample {
        fingerprint: "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1",
        id: "cobalt_strike",
        name: "Cobalt Strike",
        source_url: SALESFORCE_SAMPLE_SOURCE,
        overlap: Some(0),
        corroborates: Some((
            service_fingerprint::COBALT_STRIKE,
            "cobalt_strike_historical_jarm_profile",
        )),
    },
    HistoricalJarmSample {
        fingerprint: "1dd40d40d00040d1dc1dd40d1dd40d3df2d6a0c2caaa0dc59908f0d3602943",
        id: "asyncrat",
        name: "AsyncRAT",
        source_url: SALESFORCE_SAMPLE_SOURCE,
        overlap: Some(0),
        corroborates: Some((
            service_fingerprint::ASYNCRAT_FAMILY,
            "asyncrat_historical_jarm_profile",
        )),
    },
    HistoricalJarmSample {
        fingerprint: "22b22b09b22b22b22b22b22b22b22b352842cd5d6b0278445702035e06875c",
        id: "trickbot",
        name: "TrickBot",
        source_url: SALESFORCE_SAMPLE_SOURCE,
        overlap: Some(0),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "07d14d16d21d21d00042d43d000000aa99ce74e2c6d013c745aa52b5cc042d",
        id: "metasploit",
        name: "Metasploit",
        source_url: SALESFORCE_SAMPLE_SOURCE,
        overlap: Some(0),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "28d28d28d00028d00043d28d28d43d47390d982d099a542ccbc90628951062",
        id: "sliver_mtls",
        name: "Sliver mTLS",
        source_url: PWC_SLIVER_SOURCE,
        overlap: None,
        corroborates: Some(("sliver", "sliver_mtls_historical_jarm_profile")),
    },
    HistoricalJarmSample {
        fingerprint: "2ad2ad0002ad2ad00041d2ad2ad41da5207249a18099be84ef3c8811adc883",
        id: "sliver_historical_tls",
        name: "Sliver historical TLS",
        source_url: F5_SAMPLE_SOURCE,
        overlap: Some(9),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "00000000000000000041d00000041d9535d5979f591ae8e547c5e5743e5b64",
        id: "deimosc2",
        name: "DeimosC2",
        source_url: F5_SAMPLE_SOURCE,
        overlap: Some(0),
        corroborates: Some(("deimosc2", "deimosc2_historical_jarm_profile")),
    },
    HistoricalJarmSample {
        fingerprint: "07d14d16d21d21d07c42d43d000000f50d155305214cf247147c43c0f1a823",
        id: "metasploit_ssl_listener_2",
        name: "Metasploit SSL listener 2",
        source_url: F5_SAMPLE_SOURCE,
        overlap: Some(11),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "04d02d00004d04d04c04d02d04d04d9674c6b4e623ae36cc2d998e99e2262e",
        id: "qakbot",
        name: "QakBot",
        source_url: F5_SAMPLE_SOURCE,
        overlap: Some(62),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "21d19d00000000021c21d19d21d21db2e1191a3715fa469c667680e6cfab7f",
        id: "dridex_1",
        name: "Dridex sample 1",
        source_url: F5_SAMPLE_SOURCE,
        overlap: Some(9),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "2ad000000000000000000000000000eeebf944d0b023a00f510f06a29b4f46",
        id: "macshellswift",
        name: "MacShellSwift",
        source_url: F5_SAMPLE_SOURCE,
        overlap: Some(0),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "29d21b20d29d29d21c41d21b21b41d494e0df9532e75299f15ba73156cee38",
        id: "merlin",
        name: "Merlin",
        source_url: SALESFORCE_SAMPLE_SOURCE,
        overlap: Some(303),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "2ad2ad0002ad2ad22c2ad2ad2ad2adce7a321e4956e8298ba917e9f2c22849",
        id: "trickbot_historical_tls_2",
        name: "TrickBot historical TLS 2",
        source_url: F5_SAMPLE_SOURCE,
        overlap: Some(531),
        corroborates: None,
    },
    HistoricalJarmSample {
        fingerprint: "2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb",
        id: "mythic_macc2_shared_tls",
        name: "Mythic / MacC2",
        source_url: F5_SAMPLE_SOURCE,
        overlap: Some(14),
        corroborates: None,
    },
];

fn historical_jarm_sample(fingerprint: &str) -> Option<&'static HistoricalJarmSample> {
    HISTORICAL_JARM_SAMPLES
        .iter()
        .find(|sample| sample.fingerprint == fingerprint)
}

pub(super) fn reserved_jarm_rule_id(id: &str) -> bool {
    HISTORICAL_JARM_SAMPLES.iter().any(|sample| {
        id == sample.id
            || sample
                .corroborates
                .is_some_and(|(_, rule_id)| id == rule_id)
    }) || id == "sliver_mtls_listener_profile"
}

pub(super) fn reserved_jarm_fingerprint(fingerprint: &str) -> bool {
    historical_jarm_sample(fingerprint).is_some()
}

impl JarmObservation {
    pub(super) fn same_sni(&self, observed_sni: &str) -> bool {
        self.sni.as_deref().is_some_and(|sni| {
            !sni.is_empty()
                && !sni.bytes().any(|byte| byte.is_ascii_whitespace())
                && sni.eq_ignore_ascii_case(observed_sni)
        })
    }

    pub(super) fn corroborate(
        &self,
        family: &str,
        evidence_sni: Option<&str>,
        custom: Option<&JarmRule>,
    ) -> Option<Evidence> {
        evidence_sni.filter(|name| self.same_sni(name))?;
        let fingerprint = self.fingerprint.as_deref()?;
        let (rule_id, source_url) = if let Some(rule) = custom {
            if !rule.supports(family) {
                return None;
            }
            (rule.id.as_str(), rule.source_url.as_deref())
        } else {
            let sample = historical_jarm_sample(fingerprint)?;
            let (expected_family, rule_id) = sample.corroborates?;
            if family != expected_family {
                return None;
            }
            (rule_id, Some(sample.source_url))
        };
        Some(Evidence {
            detection_method: Some("jarm".into()),
            rule_id: rule_id.into(),
            probe: "jarm".into(),
            field_path: format!("{}/fingerprint", self.field_path),
            details: vec![("fingerprint".into(), fingerprint.into())],
            sni: self.sni.clone(),
            http_host: None,
            source_url: source_url.map(str::to_owned),
        })
    }
}

pub(super) fn catalog(evidence: &[Value]) -> Vec<DetectionMethod> {
    [
        ("jarm", "JARM", true, "tls_server_response"),
        (
            "tls_certificate",
            "TLS Certificate",
            false,
            "certificate_metadata",
        ),
        (
            "http_fingerprint",
            "HTTP Fingerprint",
            false,
            "http_response",
        ),
        (
            "protocol_fingerprint",
            "Protocol Fingerprint",
            false,
            "application_protocol",
        ),
    ]
    .into_iter()
    .map(|(id, name, additional, principle)| {
        let observed = evidence.iter().take(64).any(|item| {
            let module = item["module"].as_str().unwrap_or_default();
            match id {
                "jarm" => {
                    module == "jarm"
                        && item["result"]["attempted_probes"]
                            .as_u64()
                            .is_some_and(|n| n > 0)
                }
                "tls_certificate" => {
                    matches!(module, "tls" | "https")
                        && crate::service_fingerprint::probe_tls(item, module)
                            .and_then(|(tls, _, _)| {
                                crate::service_fingerprint::leaf_certificate(tls)
                            })
                            .is_some()
                }
                "http_fingerprint" => {
                    (module == "web_assets" && item.pointer("/result/xmrig_summary").is_some())
                        || (matches!(module, "http" | "https")
                            && (item["result"]["response"].is_object()
                                || item["result"]["redirect_response_chain"]
                                    .as_array()
                                    .is_some_and(|chain| !chain.is_empty())))
                }
                _ => {
                    !matches!(module, "jarm" | "web_assets" | "tls" | "")
                        && item["status"] == "success"
                }
            }
        });
        let active_probe = id != "protocol_fingerprint"
            || !observed
            || evidence.iter().take(64).any(|item| {
                !matches!(
                    item["module"].as_str().unwrap_or_default(),
                    "jarm" | "web_assets" | "tls" | "opcua_pubsub" | "enip_io" | ""
                ) && item["status"] == "success"
            });
        DetectionMethod {
            id: id.into(),
            name: name.into(),
            active_probe,
            additional_probe: additional
                || (id == "http_fingerprint"
                    && evidence.iter().take(64).any(|item| {
                        item["module"] == "web_assets"
                            && item.pointer("/result/xmrig_summary").is_some()
                    })),
            observed,
            principle: principle.into(),
        }
    })
    .collect()
}

pub(super) fn jarm(evidence: &[Value]) -> Option<JarmObservation> {
    evidence
        .iter()
        .take(64)
        .enumerate()
        .find_map(|(index, item)| {
            if item["module"] != "jarm" || item["truncated"] == true {
                return None;
            }
            let result = &item["result"];
            if result["profile"] != "salesforce-jarm"
                || result["active_probe"] != true
                || result["expected_probes"] != 10
            {
                return None;
            }
            let attempted = result["attempted_probes"].as_u64()?;
            let completed = result["completed_probes"].as_u64()?;
            if attempted > 10 || completed > attempted {
                return None;
            }
            let status = item["status"].as_str()?;
            if !matches!(status, "success" | "partial" | "no_response") {
                return None;
            }
            let statuses = result["probe_statuses"].as_array()?;
            if statuses.len() != attempted as usize {
                return None;
            }
            let valid = statuses
                .iter()
                .filter(|s| matches!(s.as_str(), Some("server_hello" | "rejected")))
                .count();
            if valid != completed as usize {
                return None;
            }
            let fingerprint = if status == "success" {
                let fingerprint = result["fingerprint"].as_str()?;
                if completed != 10
                    || !statuses.iter().any(|s| s == "server_hello")
                    || fingerprint.len() != 62
                    || !fingerprint
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    || fingerprint.bytes().all(|b| b == b'0')
                {
                    return None;
                }
                Some(fingerprint.to_owned())
            } else {
                if !result["fingerprint"].is_null()
                    || (status == "no_response"
                        && (completed != 10 || statuses.iter().any(|s| s != "rejected")))
                    || (status == "partial" && completed == 10)
                {
                    return None;
                }
                None
            };
            let reference_sample =
                fingerprint
                    .as_deref()
                    .and_then(historical_jarm_sample)
                    .map(|sample| JarmReference {
                        id: sample.id.into(),
                        name: sample.name.into(),
                        source_url: Some(sample.source_url.into()),
                        custom: false,
                        overlap: sample.overlap,
                    });
            Some(JarmObservation {
                status: status.into(),
                fingerprint,
                reference_sample,
                expected_probes: 10,
                attempted_probes: attempted,
                completed_probes: completed,
                sni: result["sni"]
                    .as_str()
                    .filter(|s| s.len() <= 253 && !s.bytes().any(|b| b.is_ascii_control()))
                    .map(str::to_owned),
                field_path: format!("/evidence/{index}/result"),
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn observation() -> Value {
        json!({"module":"jarm","status":"success","result":{
            "profile":"salesforce-jarm","active_probe":true,"expected_probes":10,
            "attempted_probes":10,"completed_probes":10,
            "probe_statuses":vec!["server_hello";10],"sni":"asset.example",
            "fingerprint":"41d41d41d41d41d41d41d41d41d41da0bfb9dc5a7a50dfa51c2a70be11dda8"
        }})
    }
    #[test]
    fn fingerprint_is_an_observation_without_product_or_malware_attribution() {
        let data = json!({"schema_version":2,"evidence":[observation()]});
        let result = crate::service_products::infer(Some(&data), 1234, None);
        assert!(result.products.is_empty());
        let metadata = result.product_identification;
        assert_eq!(metadata.status, "insufficient_evidence");
        assert_eq!(metadata.jarm.unwrap().completed_probes, 10);
        assert!(metadata.detection_methods[0].observed);
        assert!(metadata.detection_methods[0].additional_probe);
        assert!(!metadata.detection_methods[1].observed);
        assert!(!metadata.detection_methods[1].additional_probe);
    }
    #[test]
    fn historical_samples_are_unique_and_never_create_a_product() {
        use std::collections::HashSet;
        let mut fingerprints = HashSet::new();
        let mut ids = HashSet::new();
        for sample in HISTORICAL_JARM_SAMPLES {
            assert!(fingerprints.insert(sample.fingerprint), "{}", sample.id);
            assert!(ids.insert(sample.id), "{}", sample.id);
            let mut item = observation();
            item["result"]["fingerprint"] = json!(sample.fingerprint);
            let data = json!({"schema_version":2, "evidence":[item]});
            let result = crate::service_products::infer(Some(&data), 1234, None);
            assert!(result.products.is_empty(), "{}", sample.id);
            let observation = result.product_identification.jarm.unwrap();
            let reference = observation.reference_sample.as_ref().unwrap();
            assert_eq!(reference.id, sample.id);
            assert_eq!(reference.source_url.as_deref(), Some(sample.source_url));
            assert!(!reference.custom);
            assert_eq!(reference.overlap, sample.overlap);
            if let Some((product, _)) = sample.corroborates {
                assert!(
                    observation
                        .corroborate(product, Some("ASSET.EXAMPLE"), None)
                        .is_some()
                );
                assert!(
                    observation
                        .corroborate(product, Some("other.example"), None)
                        .is_none()
                );
                assert!(observation.corroborate(product, None, None).is_none());
            }
        }
        assert_eq!(fingerprints.len(), 14);
    }

    #[test]
    fn rejects_incomplete_zero_malformed_and_inconsistent_success_hashes() {
        let base = observation();
        for (path, value) in [
            ("/result/completed_probes", json!(9)),
            ("/result/expected_probes", json!(9)),
            ("/result/active_probe", json!(false)),
            ("/result/fingerprint", json!("0".repeat(62))),
            ("/result/fingerprint", json!("A".repeat(62))),
            ("/result/fingerprint", json!("f".repeat(63))),
            ("/result/probe_statuses", json!(vec!["rejected"; 10])),
            ("/status", json!("partial")),
            ("/truncated", json!(true)),
        ] {
            let mut item = base.clone();
            if path == "/truncated" {
                item["truncated"] = value;
            } else {
                *item.pointer_mut(path).unwrap() = value;
            }
            assert!(jarm(&[item]).is_none(), "{path}");
        }
    }
    #[test]
    fn partial_and_rejected_observations_never_publish_a_hash() {
        let mut item = observation();
        item["result"]["fingerprint"] = Value::Null;
        item["status"] = json!("partial");
        item["result"]["completed_probes"] = json!(9);
        item["result"]["probe_statuses"][9] = json!("timeout");
        let partial = jarm(&[item.clone()]).unwrap();
        assert_eq!(partial.status, "partial");
        assert!(partial.fingerprint.is_none());
        item["status"] = json!("no_response");
        item["result"]["completed_probes"] = json!(10);
        item["result"]["probe_statuses"] = json!(vec!["rejected"; 10]);
        assert!(jarm(&[item]).unwrap().fingerprint.is_none());
    }
    #[test]
    fn passive_protocol_observations_are_not_described_as_active_probes() {
        let evidence = vec![json!({"module":"opcua_pubsub","status":"success"})];
        let methods = catalog(&evidence);
        let protocol = methods
            .iter()
            .find(|m| m.id == "protocol_fingerprint")
            .unwrap();
        assert!(protocol.observed);
        assert!(!protocol.active_probe);
        let mut mixed = evidence;
        mixed.push(json!({"module":"ssh","status":"success"}));
        assert!(
            catalog(&mixed)
                .iter()
                .find(|m| m.id == "protocol_fingerprint")
                .unwrap()
                .active_probe
        );
    }
    #[test]
    fn legacy_serialized_metadata_defaults_without_claiming_collection() {
        let legacy = json!({"status":"not_matched","coverage":"complete","ruleset_revision":2,"observed_at":1234,"stale":false,"observation_ref":null});
        let restored: crate::service_products::Identification =
            serde_json::from_value(legacy).unwrap();
        assert!(restored.jarm.is_none());
        assert!(restored.detection_methods.is_empty());
    }
}
