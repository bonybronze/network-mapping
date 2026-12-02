//! Configuration for evaluators that require relationships between evidence fields.
use super::*;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service_products) struct NativeRule {
    pub id: String,
    pub name: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    pub references: Vec<String>,
}
pub(super) fn compile(
    raw: Vec<json::UniqueJson>,
    ids: &mut HashSet<String>,
) -> Result<HashMap<String, NativeRule>, String> {
    let mut result = HashMap::new();
    for json::UniqueJson(value) in raw {
        let rule: NativeRule =
            serde_json::from_value(value).map_err(|e| format!("native_rules: {e}"))?;
        if !matches!(
            rule.id.as_str(),
            "cobalt_strike_default_certificate"
                | "asyncrat_observed_2105_certificate"
                | "asyncrat_family_certificate_template"
                | "qakbot_historical_certificate_shape"
                | "sliver_mtls_listener_profile"
        ) || !ids.insert(rule.id.clone())
        {
            return Err("native_rules: 未知或重复的判定器 ID".into());
        }
        if !short_text(&rule.name, 160)
            || rule.references.is_empty()
            || rule.references.len() > 8
            || rule.references.iter().any(|r| !valid_reference_url(r))
        {
            return Err(format!("native_rules.{}: 名称或参考链接无效", rule.id));
        }
        result.insert(rule.id.clone(), rule);
    }
    Ok(result)
}
