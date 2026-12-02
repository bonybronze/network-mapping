//! User-supplied JARM references and optional links to existing C2 candidates.
use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use super::{
    super::detection_methods::JarmReference, identifier, json::UniqueJson, short_text,
    valid_reference_url,
};

const MAX_RULES: usize = 256;
const MAX_FINGERPRINTS: usize = 32;
const MAX_CORROBORATIONS: usize = 16;

#[derive(Default)]
pub(super) struct JarmRules {
    rules: Vec<JarmRule>,
    by_fingerprint: HashMap<String, usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJarmRule {
    id: String,
    name: String,
    fingerprints: Vec<String>,
    source_url: Option<String>,
    #[serde(default)]
    corroborates: Vec<String>,
    #[serde(default = "super::enabled")]
    enabled: bool,
    #[serde(default = "custom_origin")]
    origin: String,
    evidence_id: Option<String>,
    overlap: Option<u32>,
}

pub(in crate::service_products) struct JarmRule {
    pub id: String,
    name: String,
    pub source_url: Option<String>,
    corroborates: Vec<String>,
    origin: String,
    evidence_id: Option<String>,
    overlap: Option<u32>,
}

fn custom_origin() -> String {
    "custom".into()
}

impl JarmRule {
    pub(in crate::service_products) fn evidence_id(&self) -> &str {
        self.evidence_id.as_deref().unwrap_or(&self.id)
    }
    pub(in crate::service_products) fn reference(&self) -> JarmReference {
        JarmReference {
            id: self.id.clone(),
            name: self.name.clone(),
            source_url: self.source_url.clone(),
            overlap: self.overlap,
            custom: self.origin != "builtin",
        }
    }

    pub(in crate::service_products) fn supports(&self, product_id: &str) -> bool {
        self.corroborates.iter().any(|target| target == product_id)
    }
}

impl JarmRules {
    pub(super) fn compile(
        raw: Vec<UniqueJson>,
        rule_ids: &mut HashSet<String>,
        is_c2_product: impl Fn(&str) -> bool,
    ) -> Result<Self, String> {
        if raw.len() > MAX_RULES {
            return Err(format!("jarm_rules: 最多允许 {MAX_RULES} 条规则"));
        }
        let mut compiled = Self::default();
        let mut fingerprints = HashSet::new();
        for (index, UniqueJson(value)) in raw.into_iter().enumerate() {
            let path = format!("jarm_rules[{index}]");
            let rule: RawJarmRule =
                serde_json::from_value(value).map_err(|error| format!("{path}: {error}"))?;
            if !identifier(&rule.id) || !rule_ids.insert(rule.id.clone()) {
                return Err(format!("{path}.id: 规则 ID 无效或重复"));
            }
            if !short_text(&rule.name, 160) {
                return Err(format!("{path}.name: 样本名称为空或超长"));
            }
            if rule
                .source_url
                .as_deref()
                .is_some_and(|url| !valid_reference_url(url))
            {
                return Err(format!("{path}.source_url: 必须是无凭据的 HTTPS 链接"));
            }
            if !(1..=MAX_FINGERPRINTS).contains(&rule.fingerprints.len()) {
                return Err(format!(
                    "{path}.fingerprints: 必须有 1 至 {MAX_FINGERPRINTS} 个指纹"
                ));
            }
            if !matches!(rule.origin.as_str(), "builtin" | "custom")
                || rule
                    .evidence_id
                    .as_deref()
                    .is_some_and(|id| !identifier(id))
            {
                return Err(format!("{path}: 无效的来源或佐证规则 ID"));
            }
            if let Some(id) = &rule.evidence_id
                && id != &rule.id
                && !rule_ids.insert(id.clone())
            {
                return Err(format!("{path}.evidence_id: 佐证规则 ID 重复"));
            }
            let compiled_index = compiled.rules.len();
            for (offset, fingerprint) in rule.fingerprints.into_iter().enumerate() {
                let path = format!("{path}.fingerprints[{offset}]");
                if fingerprint.len() != 62
                    || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
                    || fingerprint.bytes().all(|byte| byte == b'0')
                {
                    return Err(format!("{path}: 必须是非全零的 62 位十六进制 JARM 指纹"));
                }
                let fingerprint = fingerprint.to_ascii_lowercase();
                if !fingerprints.insert(fingerprint.clone()) {
                    return Err(format!("{path}: 指纹重复"));
                }
                // Disabled rules are validated but never enter the lookup index.
                if rule.enabled {
                    compiled.by_fingerprint.insert(fingerprint, compiled_index);
                }
            }
            if rule.corroborates.len() > MAX_CORROBORATIONS {
                return Err(format!(
                    "{path}.corroborates: 最多支持 {MAX_CORROBORATIONS} 个产品 ID"
                ));
            }
            let mut targets = HashSet::new();
            for target in &rule.corroborates {
                if !identifier(target) {
                    return Err(format!("{path}.corroborates: 无效的 C2 产品 ID"));
                }
                if !is_c2_product(target) || !targets.insert(target) {
                    return Err(format!(
                        "{path}.corroborates: 未知或重复的 C2 产品 ID {target}"
                    ));
                }
            }
            if !rule.enabled {
                continue;
            }
            compiled.rules.push(JarmRule {
                id: rule.id,
                name: rule.name,
                source_url: rule.source_url,
                corroborates: rule.corroborates,
                origin: rule.origin,
                evidence_id: rule.evidence_id,
                overlap: rule.overlap,
            });
        }
        Ok(compiled)
    }

    pub(super) fn lookup(&self, fingerprint: &str) -> Option<&JarmRule> {
        self.by_fingerprint
            .get(fingerprint)
            .map(|&index| &self.rules[index])
    }

    pub(super) fn count(&self) -> usize {
        self.rules.len()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::service_products::{infer_with_rules, rules::RuleSet};

    const BUILTIN: &str = "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1";

    fn package() -> Value {
        json!({
            "schema_version":1, "ruleset_revision":11,
            "rules":[
                {"id":"console_certificate","product":{"id":"test_console","name":"Test Console"},
                 "source":"tls_leaf","basis":"certificate_template",
                 "match":{"field":"subject_dn","op":"eq","value":"CN=Test Console"},
                 "references":["https://evidence.example/certificate"]},
                {"id":"panel_page","product":{"id":"test_panel","name":"Test Panel"},
                 "source":"http_management_page","basis":"http_management_fingerprint",
                 "match":{"field":"title","op":"eq","value":"Test Panel"},
                 "references":["https://evidence.example/panel"]}
            ],
            "jarm_rules":[
                {"id":"lab_tls","name":"Lab TLS","fingerprints":["A".repeat(62), "b".repeat(62)],
                 "source_url":"https://evidence.example/jarm","corroborates":["test_console", "test_panel"]},
                {"id":"reference_only","name":"Reference only","fingerprints":["c".repeat(62)]}
            ]
        })
    }

    fn compile(package: &Value) -> Result<RuleSet, String> {
        RuleSet::compile(&serde_json::to_vec(package).unwrap())
    }

    fn scan(status: &str, fingerprint: Option<String>, sni: &str) -> Value {
        let (completed, final_slot) = match status {
            "success" => (10, "server_hello"),
            "no_response" => (10, "rejected"),
            _ => (9, "timeout"),
        };
        let mut slots = vec!["rejected"; 10];
        slots[9] = final_slot;
        json!({"module":"jarm","status":status,"result":{
            "profile":"salesforce-jarm","active_probe":true,"expected_probes":10,
            "attempted_probes":10,"completed_probes":completed,"probe_statuses":slots,
            "fingerprint":fingerprint,"sni":sni
        }})
    }

    #[test]
    fn jarm_reference_rules_compile_and_protect_reserved_entries() {
        let original = package();
        let pack = compile(&original).unwrap();
        assert_eq!(pack.count(), 2);
        assert_eq!(pack.jarm_rule_count(), 16);
        assert_eq!(pack.jarm_rule(&"a".repeat(62)).unwrap().id, "lab_tls");
        assert_eq!(pack.jarm_rule(&"b".repeat(62)).unwrap().id, "lab_tls");
        let mut legacy = original.clone();
        legacy.as_object_mut().unwrap().remove("jarm_rules");
        let previous = compile(&legacy).unwrap();
        assert_eq!(previous.jarm_rule_count(), 14);
        assert_eq!(previous.stamp.revision, pack.stamp.revision);
        assert_ne!(previous.stamp.sha256, pack.stamp.sha256);

        for (location, value, expected) in [
            ("/jarm_rules/0/id", json!("cobalt_strike"), ".id"),
            ("/jarm_rules/0/id", json!("console_certificate"), ".id"),
            ("/jarm_rules/1/id", json!("lab_tls"), ".id"),
            ("/jarm_rules/0/fingerprints", json!([]), ".fingerprints"),
            (
                "/jarm_rules/0/fingerprints/0",
                json!(BUILTIN),
                ".fingerprints[0]",
            ),
            (
                "/jarm_rules/0/fingerprints/0",
                json!("0".repeat(62)),
                ".fingerprints[0]",
            ),
            (
                "/jarm_rules/0/fingerprints/0",
                json!("g".repeat(62)),
                ".fingerprints[0]",
            ),
            (
                "/jarm_rules/0/fingerprints/0",
                json!("a".repeat(61)),
                ".fingerprints[0]",
            ),
            (
                "/jarm_rules/0/fingerprints/0",
                json!("B".repeat(62)),
                ".fingerprints[1]",
            ),
            (
                "/jarm_rules/1/fingerprints/0",
                json!("a".repeat(62)),
                ".fingerprints[0]",
            ),
            (
                "/jarm_rules/0/source_url",
                json!("https://secret@evidence.example/"),
                ".source_url",
            ),
            (
                "/jarm_rules/0/source_url",
                json!("http://evidence.example/"),
                ".source_url",
            ),
            (
                "/jarm_rules/0/corroborates",
                json!(["missing_product"]),
                ".corroborates",
            ),
            (
                "/jarm_rules/0/corroborates",
                json!(["xmrig"]),
                ".corroborates",
            ),
            (
                "/jarm_rules/0/corroborates",
                json!(["test_panel", "test_panel"]),
                ".corroborates",
            ),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(location).unwrap() = value;
            let error = compile(&changed).err().expect(location);
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn custom_jarm_annotates_without_creating_or_removing_candidates() {
        let pack = compile(&package()).unwrap();
        let tls = json!({"module":"tls","status":"success","result":{"handshake_log":{
            "client_hello":{"server_name":"lab.example"},
            "server_certificates":{"certificate":{"parsed":{"subject_dn":"CN=Test Console"}}}
        }}});
        let https = json!({"module":"https","status":"success","result":{"response":{
            "status_code":200,"headers":{"content_type":["text/html"]},"body":"<title>Test Panel</title>",
            "request":{"tls_log":{"handshake_log":{"client_hello":{"server_name":"lab.example"}}}}
        }}});
        let mut http = https.clone();
        http["module"] = json!("http");
        let second_fingerprint = "b".repeat(62);
        let match_jarm = scan("success", Some(second_fingerprint.clone()), "LAB.EXAMPLE");
        let data = json!({"schema_version":2,"evidence":[match_jarm]});
        let standalone = infer_with_rules(Some(&data), 500, None, &pack);
        assert!(standalone.products.is_empty());
        let reference = standalone
            .product_identification
            .jarm
            .unwrap()
            .reference_sample
            .unwrap();
        assert!(reference.custom);
        assert_eq!(reference.id, "lab_tls");

        for (jarm, sample, supported) in [
            (Some(match_jarm), Some("lab_tls"), true),
            (
                Some(scan("success", Some("a".repeat(62)), "elsewhere.example")),
                Some("lab_tls"),
                false,
            ),
            (
                Some(scan("success", Some("a".repeat(62)), "")),
                Some("lab_tls"),
                false,
            ),
            (
                Some(scan("success", Some("c".repeat(62)), "lab.example")),
                Some("reference_only"),
                false,
            ),
            (
                Some(scan("success", Some("d".repeat(62)), "lab.example")),
                None,
                false,
            ),
            (Some(scan("partial", None, "lab.example")), None, false),
            (Some(scan("no_response", None, "lab.example")), None, false),
            (None, None, false),
        ] {
            let expected_status = jarm.as_ref().and_then(|row| row["status"].as_str());
            let mut evidence = vec![tls.clone(), https.clone(), http.clone()];
            evidence.extend(jarm.iter().cloned());
            let data = json!({"schema_version":2,"evidence":evidence});
            let result = infer_with_rules(Some(&data), 500, None, &pack);
            assert_eq!(result.product_identification.status, "suspected");
            let observed = result.product_identification.jarm.as_ref();
            assert_eq!(observed.map(|item| item.status.as_str()), expected_status);
            let reference = observed.and_then(|item| item.reference_sample.as_ref());
            assert_eq!(reference.map(|reference| reference.id.as_str()), sample);
            if sample == Some("reference_only") {
                assert!(reference.unwrap().source_url.is_none());
            }
            assert_eq!(result.products.len(), 2);
            for (product_id, rule_id) in [
                ("test_console", "console_certificate"),
                ("test_panel", "panel_page"),
            ] {
                let product = result
                    .products
                    .iter()
                    .find(|item| item.id == product_id)
                    .unwrap();
                assert_eq!(product.assessment, "suspected");
                assert_eq!(product.evidence[0].rule_id, rule_id);
                let support = product.evidence.iter().find(|item| item.probe == "jarm");
                assert_eq!(support.is_some(), supported);
                if let Some(support) = support {
                    assert_eq!(support.rule_id, "lab_tls");
                    assert_eq!(
                        data.pointer(&support.field_path),
                        Some(&json!(second_fingerprint))
                    );
                }
            }
        }
        let data = json!({"schema_version":2,"evidence":[
            http, scan("success", Some(second_fingerprint), "lab.example")
        ]});
        let plain = infer_with_rules(Some(&data), 500, None, &pack);
        assert_eq!(plain.products[0].evidence.len(), 1);
    }
}
