# 服务产品规则包

[服务产品识别](SERVICE_PROTOCOLS.md#服务产品识别) · [搜索语法](SEARCH_SYNTAX.md)

服务端从规则 v6 起从 JSON 读取 Mythic、Empire / Starkiller 和 Sliver 的匹配条件。使用现有证据类型添加 C2 候选规则时，可以直接替换规则包并重启服务。Cobalt Strike、AsyncRAT / DcRAT 和 QakBot 继续由内置代码判定。内置 v7 收窄为 C2 候选，v8 增加内置 XMRig 声明判定，v9 增加 BitRAT、QuasarRAT、OrcusRAT 和 VenomRAT 分支的证书候选，v10 增加 Fennec RAT 证书和 CHAOS RAT 管理页，v11 增加 Supershell 同源落地页规则与 AsyncRAT 证书样本。外部规则的证据来源及规则文件格式保持兼容。JARM 保存 TLS 观测及 14 个公开历史参考样本，并由内置判定器按[同一观测和 SNI 条件](SERVICE_PROTOCOLS.md#检测方式与-jarm-主动采集)附加到既有候选证据。

## 本次扩充的内置规则

规则包修订仍为 **11**。内置 JSON 从 10 条增至 21 条，另增加一条需要同 SNI 证书与 JARM 的 Sliver 组合判定。已存投影通过规则包 SHA-256 识别内容变化，存量搜索结果按原观察重建。

| 产品 ID | 规则 ID | 适用证据 |
| --- | --- | --- |
| `poshc2` | `poshc2_default_leaf` | 默认自签名叶证书，两侧 DN 含上游的完整字段组合 |
| `caldera` | `caldera_legacy_management_html` | 4.x 默认标题、Logo 和表单结构 |
| `caldera` | `caldera_magma_management_html` | 5.x Magma 标题、挂载节点、同源图标和模块脚本路径 |
| `hookbot` | `hookbot_management_html_icon` | 面板标题及该观察中同源 favicon 的公开样本摘要 |
| `supershell` | `supershell_management_direct_html` | 直接返回的 200 登录页，匹配标题、表单元素、Logo 和登录脚本 |
| `adaptixc2` | `adaptixc2_docker_default_leaf` | 上游 Docker 模板的默认自签名证书和两侧 DN 组合 |
| `deimosc2` | `deimosc2_management_html` | 管理页专有标题、挂载节点及同源图标结构 |
| `brute_ratel` | `brute_ratel_observed_leaf` | Unit 42 研究公布的历史叶证书 SHA-256 |
| `covenant` | `covenant_management_html` | 默认管理页标题、挂载节点和 Covenant 专用样式及 Blazor 资源 |
| `nimplant` | `nimplant_management_html` | 上游发布页面标题（忽略 ASCII 大小写）、同源双 favicon 和 Next.js 页面结构 |
| `merlin` | `merlin_legacy_distributed_leaf` | 上游 v0.6.4 源码校验的历史测试叶证书 SHA-1 |
| `sliver` | `sliver_mtls_listener_profile` | 公开 mTLS JARM 与同 SNI 下的空颁发者、ECDSA、两年或三年有效期等叶证书模板 |

Caldera 以同一个产品 ID 展示两个版本的界面。Covenant 模板所用的单个 `<base href="/">` 保持同源，其他 `base[href]` 使页面退出匹配。Brute Ratel 和 Merlin 规则只覆盖特定历史叶证书。产品候选用于核实端口上的部署证据。

## 导出、校验和启用

```bash
network_mapping_server product-rules export > builtin-product-rules.json
cp builtin-product-rules.json product-rules.json
# 修改 product-rules.json，并增加 ruleset_revision
network_mapping_server product-rules validate --file product-rules.json --against builtin-product-rules.json
network_mapping_server product-rules test --file product-rules.json --fixtures docs/examples/product-rules-fixtures.json
```

三个子命令可离线运行。省略 `--file` 时校验或回放内置包。在后续修改时，`--against` 使用上一份实际启用的规则包。校验输出修订号、条数和原始文件字节的 SHA-256。修改文件内容时应增加修订号，包括回退到先前条件的情况。

```toml
[product_rules]
file = "product-rules.json"
```

文件模式下，相对路径以配置文件所在目录为基准。环境模式使用 `NM__PRODUCT_RULES__FILE`，相对路径以进程工作目录为基准。容器中可将规则文件只读挂载。省略配置或使用空字符串时加载内置包。外部包替换内置可配置规则全集，保留现有规则时需将它们一并放入文件。显式配置的文件缺失或校验失败会阻止服务启动。

使用外部规则包的部署可从新版服务端导出 v11，将需要的规则合并到现用包，递增现用修订号，再执行校验和回放。v11 的 `landing_path` 条件由新版服务端解析。[RAT 证书范围](SERVICE_PROTOCOLS.md#rat-默认证书) · [Supershell 管理端](SERVICE_PROTOCOLS.md#supershell-管理端)

服务启动日志的 `ProductRulesLoaded` 事件包含来源、修订号、摘要和规则条数。将其与 `validate` 的结果核对。详情的 `product_identification.ruleset_revision` 与 `ruleset_sha256` 可核对实际执行过的规则包。

## 自定义 JARM 规则

在同一 JSON 的顶层添加可选的 `jarm_rules`。以下片段表示一条含两个指纹的参考规则。示例指纹用于说明格式，实际配置应填写已采集的完整指纹。

```json
{
  "jarm_rules": [
    {
      "id": "lab_gateway_tls",
      "name": "实验室网关 TLS",
      "fingerprints": [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      ],
      "source_url": "https://inventory.example/jarm/lab-gateway",
      "corroborates": ["sliver"]
    }
  ]
}
```

| 字段 | 含义 |
| --- | --- |
| `id` | 稳定的规则 ID，与包内产品规则、自定义 JARM 规则和内置 JARM ID 共享校验 |
| `name` | 端口详情显示的名称，最多 160 字节 |
| `fingerprints` | 1 至 32 个完整的 62 位十六进制指纹，匹配时统一为小写。拒绝全零、重复及内置指纹 |
| `source_url` | 可选的无凭据 HTTPS 引用链接 |
| `corroborates` | 可选的 C2 产品 ID 列表，最多 16 个。可引用同一规则包的 C2 产品，以及内置代码识别的 `cobalt_strike`、`asyncrat_family`、`qakbot` 和 `sliver` |

一个规则包最多包含 128 条自定义 JARM 规则。成功采集的指纹精确命中时，端口详情显示「自定义 JARM 线索」。省略 `corroborates` 时，规则独立提供线索。已有候选与 JARM 来自同一次服务观测，且证据中的非空 SNI 一致时，指定的候选才额外记录一条 JARM 佐证。JARM 缺失、部分采集、全部拒绝或成功未命中时，证书和管理页继续按原有证据判定。

配置时可先导出内置包，将上面的 `jarm_rules` 合并到顶层并保留需要的 `rules`，然后用现有 `product-rules validate` 和 `product-rules test` 校验，再重启服务。启动日志及两条命令的摘要将显示自定义 JARM 规则数 `jarm_rules`。内置规则修订保持 v11，自定义内容随外部规则包 SHA-256 记录。已有原始观测可用于重建端点投影，以更新存量线索和佐证。

## 字段和条件

| 字段 | 含义 |
| --- | --- |
| `schema_version` | 文件结构版本，当前为 `1` |
| `ruleset_revision` | 内容修订号，最小值为 `6` |
| `rules[].id` | 稳定的规则 ID，在包内唯一，直接进入候选证据 |
| `product` | 包含 `id`、`name` 和可选的 `component`，同一产品 ID 的名称和组件须一致 |
| `source` | `tls_leaf` 或 `http_management_page` |
| `basis` | 证书使用 `certificate_template` 或 `historical_certificate_heuristic`，管理页使用 `http_management_fingerprint` |
| `match` | 匹配条件树 |
| `references` | HTTPS 参考链接数组，第一项随证据展示 |
| `prefilter` | 可选的 HTTP 正文原始子串，区分大小写，用于跳过无关页面 |

产品 ID 和规则 ID 以小写字母开头，可包含小写字母、数字、下划线和连字符。内置 Rust 规则使用的产品 ID，以及已退役的 `nginx`、`apache_http_server`、`openssh`，均为保留 ID。

```json
{
  "all": [
    { "field": "subject_dn", "op": "eq", "value": "CN=Example Console" },
    {
      "any": [
        { "field": "issuer_dn", "op": "eq", "value": "CN=Example CA" },
        {
          "all": [
            { "field": "self_signed", "op": "eq", "value": false },
            { "field": "signature_algorithm", "op": "eq", "value": "ecdsa_sha256" }
          ]
        }
      ]
    },
    {
      "none": [
        { "field": "issuer_dn", "op": "eq", "value": "CN=Test CA" },
        { "field": "subject_dn", "op": "contains", "value": "Demo" }
      ]
    }
  ]
}
```

每个分组只能有一个 `all`、`any` 或 `none` 键，值为非空数组。这个示例等价于 `A AND (B OR (C AND D)) AND NOT (E OR F)`。缺失字段为未知。只要有明确为真的分支，`any` 就为真。只有每一条分支都明确为假，`none` 才为真。整个表达式为真时产生 `suspected` 候选。

普通条件用 `field` 和 `op`。等值 `eq` 使用 `value`，集合 `in` 使用 `values`。文本支持 `eq_ignore_ascii_case`、`contains` 和 `regex`。可选 `evidence_key` 用于设置证据摘要中的字段名称。

- `tls_leaf` 支持 `subject_dn`、`issuer_dn`、`self_signed`、`signature_algorithm`、`fingerprint_sha1`、`fingerprint_sha256` 和 `validity_end`。布尔字段使用 JSON 布尔值。证书摘要使用小写十六进制。ECDSA 别名规范为 `ecdsa_sha256`、`ecdsa_sha384` 或 `ecdsa_sha512`。
- `http_management_page` 支持 `title`、`landing_path`、`direct_response`、`favicon_md5`、`element`、`element_text` 和 `element_attribute`。元素相关字段需要 `selector`，属性条件还需要 `attribute`。`element` 只使用 `exists`。元素文本合并空白，多个符合选择器的元素中任意一个命中即可。元素存在性可由完整 DOM 判定。文本或属性取值缺失时按未知处理。`landing_path` 读取同源校验通过的最终落地 URL 的路径部分，直接响应和无落地证据的情况按未知处理。 `direct_response` 为布尔值，直接的 200 HTML 响应为真，已核对的跳转落地页为假。`favicon_md5` 仅从同源并能关联到该响应的网页富化字节计算。
- 条件组始终在单一叶证书或单一管理页内求值。HTTP 响应完整性与同源检查由取证层执行。规则中的链接与标记只用于本地比对和解释。

## 回放和搜索验证

回放文件是 JSON 数组。每项含 `name`、原始 `data`、`expected_rule_ids` 和可选的 `observed_at`、`expected_status`、`expected_coverage`、`expected_paths`、`expected_jarm`。预期规则 ID 列表按集合比较，未命中用空数组。`expected_jarm` 提供预期的 `status` 和可选的历史 `sample_id`，自定义命中时可把 `sample_id` 设为对应的自定义规则 ID。只给 `status` 时要求该观测无参考样本。命令列出候选组件、规则 ID、原始路径和 JARM 观测，任何样本不符时返回非零退出码。证书与 JARM 的组合回放使用合成观测验证证据关联。[回放样本](examples/product-rules-fixtures.json)

新扫描使用启动时加载的规则。资产详情在原始证据仍可用时可按新规则重算。搜索读取已保存的投影，存量结果需用同一份规则包重建。重建期间固定进程内规则快照，续跑要求规则版本、摘要和内置判定逻辑版本与断点一致。旧版本已开始的重建应使用原程序完成后再升级。验证新增规则时核对 `product = 产品ID`，删除规则时核对旧候选已从重放后的投影消失。[投影升级与回滚](SERVICE_PROTOCOLS.md#存储升级与回滚)
