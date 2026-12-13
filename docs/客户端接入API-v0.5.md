# PhoneHub 客户端 API 接入说明（API 1）

> 现行接口契约，服务端基线 v0.5.129（API 1 兼容；登录合并接口自 v0.5.128 起）。部署版本请以实际后台为准。管理员 Cookie 接口不供客户端使用。运维与发布管理见 [运维指南](运维备份与升级.md) 和 [自动发布 API](自动化核心更新API-v0.5.12.md)。

## 一、地址与认证

**唯一受支持的接口地址**：https://data.tmd.pet/license/api/phonehub.php?action=ACTION

旧版 `/phonehub/api.php` 已停止支持，不能再由后台“接管”或自动重写。所有测试客户端必须改用以上路径；已部署旧文件或旧 Nginx 路由须在生产站点核实并单独下线。

- health：GET，无认证，返回 ok/service/api/mobile_binding；当前协议号 api=1。
- login：POST，JSON body，传 username/password/device_id，不传 Bearer。
- `registration_status`、`register`：JSON POST，无需 Bearer；注册不自动登录。
- `scrcpy_download`、`main_program_download`：公开只读 GET，无需 Bearer，支持 ETag / 304。
- `public_announcements`：JSON POST，无需登录。
- `feedback_submit`：JSON POST，支持已登录或未登录两种提交方式。
- 其他受保护 action：POST，Content-Type: application/json，Authorization: Bearer TOKEN。
- 所有经过认证的请求都必须传 device_id（与登录时相同的 64 位小写十六进制 SHA-256）。
- 登录后 token 为 64 位小写十六进制，8 小时到期；expires_at 为 Unix 秒。
- JSON 请求不超过 64 KiB；`ai_chat` 例外，上限 256 KiB。错误为 HTTP 4xx/5xx、ok:false、error 中文描述；部分接口还返回 error_code。

### 登录请求

~~~json
{"username":"customer_001","password":"Example-Password-123","device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
~~~

POST ?action=login，返回：

~~~json
{"ok":true,"token":"<64位十六进制令牌>","expires_at":1794830400,"username":"customer_001","license_until":"2026-12-31 15:59:59","entitlements":["douyin"]}
~~~

**电脑名额满额时自动换机：** 新电脑输入正确账号和密码登录时，服务端会在数据库事务中撤销当前客户**最早登录的有效电脑**的全部会话，释放名额后登录新电脑；无需额外传 `replace_device_id`。默认以最早建立的有效会话 ID 排序；不是按最后操作时间。若后台降低了名额并存在多台超额电脑，会按顺序撤销足够多的旧设备，确保新登录后不超额。相同电脑重新登录仅替换自己的会话令牌，不会无故踢掉其他电脑。旧电脑下次调用受保护接口会收到登录态失效错误（HTTP 401），应清空本地令牌并返回登录页。

仍兼容可选的 `replace_device_id`：新登录需要腾出名额时，若指定的有效设备属于同一客户，优先撤销指定设备；否则自动选择最早登录的电脑，不再要求用户手动选择。

登录成功返回 `replaced_devices`（非负整数，表示本次撤销的**不同电脑数量**，0 表示无需替换），不包含被撤销设备的标识或令牌；其余字段及 API 1 协议保持兼容。密码错误、停用账号、授权到期、黑名单电脑或电脑名额为 0 时仍拒绝登录，不撤销其他电脑。

### 登录核心清单与初始化快照（服务端 v0.5.128+）

旧客户端不传以下字段时，登录响应保持原样。PhoneHub 0.17.89 / 更新器 1.2.7 可使用 `login_core_channel`；初始化快照 `login_bootstrap` 为新增独立可选协议，客户端需显式适配。

~~~json
{"username":"customer_001","password":"Example-Password-123","device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","login_core_channel":"beta","client_version":"0.17.89","login_bootstrap":{"phones":[{"phone_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"package_versions":{"douyin":0}}}
~~~

- `login_core_channel` 仅接受 beta/stable。登录事务提交后，返回 `login_core.ok=true`、`latest_version` 及 `release`（id、platform、channel、version、min_client、manifest、signature、sha256、size_bytes、filename）。客户端用内置公钥验签、核验通道和依赖；不信任响应提供的密钥。
- 若明确无可用核心，返回 `login_core={"ok":false,"error_code":"CORE_UNAVAILABLE"}`，客户端应停止核心加载，不降级复用。查询暂时失败或清单超过 8 KiB 时省略此字段，按原 update_check 流程处理。
- `login_bootstrap` 可为 true（不指定手机及本地包版本），或与批量心跳相同的对象（phones 最多 8 台，package_versions 最多 16 项）。返回与 license_status 相同的字段，以及 `batch.phones`（逐手机 bound/status）、`batch.packages`（版本、download_allowed、update_available）和 `batch.ai`（enabled/server_mode_available/client_key_allowed）。features 保留 MCP/Skill 等实际可用能力标识。
- 未提供已通过校验的手机时，操作包 download_allowed 保守为 false。快照不自动绑定、解绑或刷新手机 last_seen；不返回操作包 envelope、content_key 或 AI 密钥。首次手机自检、实际下载、工作区再次登录时的实时 update_check 和周期心跳仍遵守既有校验。不能把快照当作长期授权。
- 可选初始化数据与核心清单合计按 8 KiB 上限控制，优先保留核心清单；初始化数据异常、参数无效或超出预算时省略 login_bootstrap，客户端使用原查询流程。不会因可选查询失败撤销已提交的登录。
- 不记录密码、会话令牌或完整登录响应。登录快照不等于整包下载或实际启动完成，性能需分别测量。

### 登录初始化响应与客户端接入顺序

以下为 `login_bootstrap` 的结构示例（仅展示初始化字段，不是完整登录响应；数字、权限和版本均为示例）：

~~~json
{
  "login_bootstrap": {
    "ok": true,
    "username": "customer_001",
    "server_time": 1794830400,
    "session_expires_at": 1794859200,
    "license_until": "2026-12-31 15:59:59",
    "plan_name": "示例套餐",
    "entitlements": ["douyin", "mcp"],
    "mobile": {"mobile_limit": 2, "active_count": 1},
    "computer": {"device_limit": 3, "used": 1},
    "features": {"mobile_bind": true, "mobile_unbind": true, "package_requires_mobile_binding": true, "update_check": true, "update_download": true, "log_batch": true, "device_list": true, "device_revoke": true, "mcp_available": true},
    "settings": {"session_check_seconds": 120, "mobile_heartbeat_seconds": 300, "log_batch_max": 50, "client_heartbeat_seconds": 120},
    "batch": {
      "phones": [{"phone_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "bound": true, "status": "bound"}],
      "packages": [{"package_id": "douyin", "version": 1, "download_allowed": true, "update_available": true}],
      "ai": {"enabled": true, "server_mode_available": true, "client_key_allowed": false},
      "limits": {"phones": 8, "package_versions": 16}
    }
  }
}
~~~

客户端接入建议（不代表已修改客户端源码）：

| 情况 | 客户端处理 |
|---|---|
| 未请求或未返回 login_core | 使用原 update_check；先验签再下载 |
| login_core.ok=true | 严格核验内置公钥、签名、版本、通道、摘要、组件依赖及最低客户端版本 |
| login_core.ok=false / 清单验签失败 | 停止核心加载，不使用历史缓存绕过拒绝 |
| login_bootstrap 完整且与本次会话及请求一致 | 初始化展示和已覆盖的只读权限查询可复用，无需立即重复请求 license_status、capabilities 或 package_check |
| 未返回 login_bootstrap | 使用现有 client_heartbeat.batch 或分项状态查询 |
| 已返回但结构错误、手机 ID 不一致或状态冲突 | 不信任快照，重新执行对应实时检查；不得据此授予权限 |
| 本次登录无法获得实际手机指纹 | 待识别后执行独立手机检查；不能将空 phones 视为已授权 |
| 工作区再次登录复用已加载核心 | 仍执行实时 update_check；不跳过撤销、版本或授权检查 |

启动时只阻塞必须完成的核心验签、组件校验和授权自检；公告、历史记录、非必要界面数据可在进入主界面后异步读取。独立任务可并行，存在依赖的步骤必须按顺序执行。缓存仅复用经校验的内容，不缓存授权结论；退出、切换账号或会话失效时清空初始化权限快照。

### 共用的已登录请求范例

~~~http
POST /license/api/phonehub.php?action=mobile_list HTTP/1.1
Content-Type: application/json
Authorization: Bearer <登录令牌>
~~~

~~~json
{"device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
~~~

## 二、全部客户端 action

| action | 额外请求字段 | 成功响应与含义 |
|---|---|---|
| health | 无 | 服务健康、API 版本 |
| registration_status | 无 | registration_enabled |
| register | username, password, device_id | HTTP 201，账号、套餐代码、授权额度、license_until |
| scrcpy_download | 无（GET） | download_url、cache_ttl_seconds |
| main_program_download | 无（GET） | download_url、cache_ttl_seconds |
| login | username, password, device_id，可选 replace_device_id、login_core_channel、login_bootstrap、client_version | token、expires_at、entitlements，可选 login_core / login_bootstrap |
| session | 无 | 现有登录状态，原 API 1 保持不变 |
| logout | 无 | 注销当前登录令牌 |
| password | old_password, new_password | 修改密码，保留当前会话，撤销其他会话 |
| public_announcements | 可选 before_id 或 sort=pinned + cursor，无需登录 | 已发布的公开公告 |
| announcements | 可选 before_id 或 sort=pinned + cursor | announcements、next_before_id、next_cursor |
| feedback_submit | device_id, content；未登录可选 username、contact | HTTP 201，反馈 ID |
| license_status | 无 | 授权/套餐名称 plan_name/平台权限/设备额度/能力开关/心跳参数 |
| capabilities | 无 | 同 license_status |
| client_config | 无 | 同 license_status |
| client_heartbeat | 可选 batch | 授权状态、last_active_at、心跳间隔，可选批量结果 |
| device_list | 无 | 当前账号占用名额的电脑会话及到期时间 |
| device_revoke | target_device_id | 踢掉指定电脑，返回 revoked |
| mobile_bind | phone_id，可选 display_name、phone_model | 绑定安卓手机指纹；返回 bound、mobile_limit、active_count |
| mobile_list | 无 | 当前用户的 devices、mobile_limit、active_count |
| mobile_check | phone_id | 检查绑定与黑名单，返回 bound |
| mobile_heartbeat | phone_id，可选 phone_model | 绑定检查、刷新 last_seen 和可选型号 |
| mobile_unbind | phone_id | 解绑安卓手机，释放名额 |
| package_list | 无 | 客户可用操作包列表与 download_allowed |
| package_check | package_id | 包版本与下载资格 |
| package | package_id | 原 API 1 的 envelope + content_key，服务端加手机绑定限制 |
| update_check | platform, channel, current_version，可选 client_version | available/latest_version/release |
| update_manifest | platform, channel, current_version，可选 client_version | 同 update_check |
| update_list | platform, channel，可选 client_version | releases[] 历史可用更新版本 |
| update_download | release_id，可选 client_version | ZIP 二进制，支持 HTTP 单段 Range |
| log_upload | level, event, message | received:1 |
| log_batch | logs 数组 | received:本批数量 |
| ai_status | 无 | AI 是否开放、服务器模式/BYOK 状态与额度；不返回密钥 |
| ai_chat | credential_mode, messages 等 | 非流式 DeepSeek 兼容 Chat Completions JSON |

受保护的 JSON 请求均另需登录时的 device_id；login/register 已在表中列出，公开状态查询和下载地址查询无需 device_id。未知 action 返回 404。

`license_status`、`capabilities`、`client_config` 和 `client_heartbeat` 均返回字符串 `plan_name`。已绑定套餐的账号返回后台套餐名称，套餐停止分配后现有客户仍显示该名称。旧账号显示「原有授权」，手工设置额度的账号显示「自定义」，找不到历史模板时显示「已停用或未知套餐」。该字段用于展示，授权额度和功能权限仍取自对应的授权字段。

## 三、注册、密码与会话

用户名为 3–64 位英文字母、数字、下划线或短横线。新密码至少 9 字节；数字、大小写字母、符号可自由组合，不要求混合类别或强度评分；不允许汉字和 NUL。注册为 9–72 字节，后台开户和改密为 9–128 字节（未安装 Argon2id 时最多 72 字节）。登录不重新强制新密码的最低长度；含汉字的旧客户密码需管理员重置，或使用仍有效的会话改密。后台开户可留空自动生成密码，修改已有客户必须走专用重置流程，重置撤销全部电脑会话。

`registration_status`：JSON POST `{}`，返回 `{"ok":true,"registration_enabled":false}`。默认关闭。注册只需 username、password、device_id：

~~~json
{"username":"new_user","password":"Example!9","device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
~~~

`register` 成功 HTTP 201，返回 username、opening_plan_code、device_limit、mobile_limit、license_until（UTC 字符串或 null）。不返回 token，不自动绑定手机；随后 login。后台设置默认套餐、分组、授权天数（0 永久，1–3650 天）、平台与 AI 权限及每日额度（0–5000）、BYOK。客户端提交这些授权字段均忽略。停用默认套餐或删除空的默认分组会关闭注册；修改策略不追改已有客户。每小时每来源 IP 和电脑 ID 最多 5 次有效格式注册尝试，全站 100 次（含重复账号）。

| HTTP | 注册错误码 |
|---|---|
| 400 | INVALID_REGISTRATION |
| 403 | REGISTRATION_CLOSED / REGISTRATION_REJECTED |
| 409 | REGISTRATION_REJECTED |
| 429 | REGISTRATION_RATE_LIMIT |
| 503 | REGISTRATION_UNAVAILABLE |

`password`：Bearer + device_id，字符串 old_password、new_password。成功 `{"ok":true}`，同一事务更新哈希并撤销其他会话，保留当前有效会话。原密码错误 403，格式错误 400，并发重置或授权失效 401；401 后重新登录，不自动重试改密。登录按账号/IP 每 15 分钟最多 10 次尝试，繁忙时可返回 503；满额换机仍在事务内完成。登录响应另有 frequent_replacement（近期频繁换机提示），不能当作自动封禁。

## 四、手机绑定（APP 接入重点）

现行服务端仅接收手机指纹 `phone_id`，以及可选 `display_name`、`phone_model`（各最多 120 字节）。不再采集 IMEI 或手机号。phone_id 为 64 位小写十六进制 SHA-256，是授权标识而非可信硬件证明；建议由稳定、非敏感设备标识推导。

POST ?action=mobile_bind：

~~~json
{"device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","phone_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","display_name":"Android 设备 1","phone_model":"Android"}
~~~

成功：

~~~json
{"ok":true,"phone_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","bound":true,"mobile_limit":3,"active_count":1}
~~~

mobile_limit=0 表示不允许绑定，不表示无限制。手机名额是有效绑定总数，不是当前 USB 在线数量。新增绑定由服务端按客户行锁+事务检查额度；解绑释放名额。APP 应根据自己的 ADB 设备检测结果调用 mobile_bind/mobile_heartbeat。

### 操作包下载强制条件

必须同时满足：登录有效 + 账号正常未到期 + entitlements 含平台 + 手机额度大于 0 + 至少存在一个 enabled=1 的安卓手机绑定 + 操作包可用。只设置额度、没有真实绑定记录，package 仍然被拒绝。解绑最后一台手机后，再次禁止下载。

package 返回结构仍为：

~~~json
{"ok":true,"envelope":{"manifest":"<Base64>","signature":"<Base64>","nonce":"<Base64>","ciphertext":"<Base64>"},"content_key":"<Base64>"}
~~~

该机制检验“已绑定”，不要求下载瞬间手机插着 USB；是否在线应由 APP 自行判断。

### 设备隐私与黑名单（现行）

旧客户端传入 `imei` 或 `phone_number` 时服务端忽略，不校验、不生成新摘要、不保存、不返回对应状态。已有历史摘要仍用于维持既有禁令。后台电脑 ID 与手机指纹独立拉黑；解除黑名单不会自动恢复绑定。命中禁令时不应继续使用设备授权。不要采集或上传原始 IMEI、手机号。

### MCP、Codex、DeepSeek Harness 与 Skill 云端控制

MCP 子平台采用独立、默认关闭的开关：

| 平台 ID（更新目标） | 云端全局开关 | 客户授权字段 |
|---|---|---|
| `mcp`（原有 MCP） | `mcp_enabled` | `mcp` |
| `mcp-codex`（Codex MCP） | `mcp_enabled` + `mcp_codex_enabled` | `mcp` + `mcp-codex` |
| `mcp-harness`（DeepSeek Harness MCP） | `mcp_enabled` + `mcp_harness_enabled` | `mcp` + `mcp-harness` |
| `skill`（原有 Skill） | `skill_enabled` | `skill` |

相关全局开关默认 `0`。已存在的 `mcp` 客户权限**不会自动获得** Codex/Harness 权限。只有主管理员能够新授予这些子平台，普通管理员不能绕过。

对于 `license_status`、`capabilities`、`client_config`、`client_heartbeat`，`features` 采取 **true-only 正向能力披露**：只返回服务器实际开放且该客户已获授权的功能，未开放项整个字段省略，不返回 `false`。例如客户仅开放原有 MCP：

~~~json
{
  "features": {
    "mobile_bind": true,
    "mobile_unbind": true,
    "package_requires_mobile_binding": true,
    "update_check": true,
    "update_download": true,
    "log_batch": true,
    "device_list": true,
    "device_revoke": true,
    "mcp_available": true
  }
}
~~~

若 Codex MCP、DeepSeek Harness MCP、Skill 未被授权，`mcp_codex_available`、`mcp_harness_available` 和 `skill_available` **不出现**。客户端以 `features?.mcp_codex_available === true` 作为允许条件，不能把字段缺失当成允许。这个规则只用于**能力披露**，不改变操作结果中的 `ok`、`available`、`bound` 等协议布尔值，因为客户端需要区分失败、未绑定、没有更新等正常状态。

这只减少对客户端的未授权能力提示，并非权限安全边界。已知端点仍可能被直接请求，服务端每次调用和下载都会重新验证登录状态、客户授权、全局开关和设备限制，不能只依赖客户端是否看到某个字段。

客户端使用 `update_list`、`update_check`、`update_manifest` 或 `update_download` 时，服务端根据平台 ID、全局开关与客户授权执行校验；未开放时返回 `FEATURE_DISABLED`，客户未授权时返回 `NOT_ENTITLED`。

独立发布 ZIP 仍需要主管理员操作，签名清单及 ZIP SHA-256 校验沿用现有客户端更新机制。对于旧版 `mcp`，旧权限和发布行为保持兼容。已下载安装到客户电脑的本地文件不会因云端停用而被远程删除，软件客户端必须自行执行重新联网后的撤销策略。

`douyin` 与 `douyin-notification` 共用抖音授权，但为独立包 ID、版本、上架及下载记录；只有该通知子包明确共享权限，不按任意前缀授予。服务端选择最高启用整数版本；全部停用则不可下载。授权客户端同时获得 envelope 和 content_key，因此加密封装不保证客户端无法提取内容。

## 五、心跳与批量检查

`client_heartbeat` 返回当前授权、plan_name、设备额度、features、settings、last_active_at（Unix 秒）。建议间隔 120 秒（settings.client_heartbeat_seconds）；手机心跳建议 300 秒。登录立即记录活跃，电脑会话与客户活跃时间最多每 5 分钟更新一次；手机自身 last_seen 按绑定接口更新。没有 batch 的响应不包含批量结果。

请求示例（演示字段，`phone_id` 为客户端已获取的 64 位十六进制指纹）：

```json
{
  "device_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "batch": {
    "phones": [
      {"phone_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
    ],
    "package_versions": {"douyin": 4}
  }
}
```

成功响应继续包含 `username`、`server_time`、`session_expires_at`、`license_until`、`entitlements`、`mobile`、`computer`、`features`、`settings`，另外：

```json
{
  "batch": {
    "phones": [{"phone_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","bound":true,"status":"bound"}],
    "packages": [{"package_id":"douyin","version":5,"download_allowed":true,"update_available":true}],
    "ai": {"enabled":true,"server_mode_available":true,"client_key_allowed":false},
    "limits": {"phones":8,"package_versions":16}
  }
}
```

- `phones` 最多 8 项，必须为 `{"phone_id":"…"}` 对象的数组；历史 `imei` / `phone_number` 字段仅为旧客户端兼容而忽略，不应再发送。重复手机、非法身份/版本数据、超限批次均返回有 `error_code` 的结构化 400。
- 服务端逐个按**当前数据库**核验该用户的绑定、设备黑名单及**最旧有效绑定优先**的手机额度。手机状态为 `bound`、`not_bound`、`blacklisted`、`quota_exceeded`、`quota_disabled`。只有 `bound=true` 刷新 `last_seen`。客户端遇到任何其他状态必须立即将该手机视为不可用；不可沿用先前授权。
- `packages` 只包含当前客户已授权、服务器启用、对应全局开关开启的操作包，不返回 `envelope` 或 `content_key`。下载资格仍需至少有**本批通过核验**的手机；`update_available` 仅按服务端版本与客户端上报版本比较，客户端版本**不参与权限判断**，未提交版本返回 `null`。资源变化后仍需调用原 `package` 端点，由服务端重新检查授权和有效手机绑定。
- `ai` 只返回有效 AI 策略、可用服务器模式与 BYOK 许可三个布尔字段；同时遵守当前用户每日额度，不返回任何上游密钥、密文、Token 或密钥是否存在的原始内容。
- 请求体继续采用现有 64 KiB 限制，手机 8 项/包版本 16 项；这不是延长客户端离线有效期或绕过手机心跳的许可。旧客户端继续使用原调用即可；新客户端只有拿到明确的当次 `bound=true` 和 `download_allowed=true` 才能采用批量结果。
- **安全边界：** `batch` 是当前状态快照，不能代替实际下载时再次验权。手机指纹不是可信硬件证明；不保证客户端本机不会被逆向、Hook 或读取内存。

批量请求中 package_versions 为 0–2147483647 的整数映射。按当前实际检测的 phone_id 关联返回值；只有 status=bound 且 bound=true 可使用。若服务端完全不返回 batch，可回退到分项授权检查；若已返回但结构不正确、设备 ID 不匹配或结果冲突，拒绝使用，不以缓存授权替代。实际下载仍须独立验权，客户端自行判断 USB 在线状态。

## 六、客户端核心更新（独立于操作包）

管理员后台地址：https://data.tmd.pet/license/?view=releases

上传 ZIP、填写 platform（core/douyin/xiaohongshu/mcp/skill/mcp-codex/mcp-harness）、channel（stable/beta）、version（如 0.8.0）、min_client、notes 后，服务端：

1. 检验 ZIP 路径和大小，保存到不对外开放的 storage/updates。
2. 计算 ZIP SHA-256。
3. 首次发布时生成并保存长期 Ed25519 签名密钥，签名原始 UTF-8 manifest JSON 字节。
4. 返回已签名 manifest 的 Base64、签名 Base64、版本号、字节数、SHA-256、release_id。
5. 有效客户用 update_download + Bearer 下载 ZIP，支持 Range: bytes=start-end（返回 206 与 Content-Range）。

查询新版本：

~~~json
{"device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","platform":"core","channel":"stable","current_version":"0.7.1"}
~~~

POST ?action=update_check。可能响应：

~~~json
{"ok":true,"available":true,"current_version":"0.7.1","latest_version":"0.8.0","download_action":"update_download","release":{"id":1,"platform":"core","channel":"stable","version":"0.8.0","min_client":"0.7.1","manifest":"<Base64原始JSON>","signature":"<Base64 Ed25519>","public_key":"<Base64公钥>","sha256":"<64位十六进制>","size_bytes":123456,"filename":"phonehub-core.zip","notes":"版本说明"}}
~~~

下载请求：

~~~json
{"device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","release_id":1}
~~~

POST ?action=update_download，成功响应为 application/zip，不是 JSON。Range 下载仍然必须附带相同 Bearer 头。

### 分段下载、失败处理及本地复用

- 仅支持单段 `Range: bytes=start-end` 或 `bytes=start-`；有效分段返回 206、Content-Range 和 Content-Length，整包返回 200。多段范围、后缀范围、越界范围返回 416 / INVALID_RANGE。越界响应附带 `Content-Range: bytes */总长度`。
- 每个请求独立重新核对会话、电脑标识、发布状态、授权和可选 client_version。文件不存在、长度异常或摘要不一致返回 503 / FILE_UNAVAILABLE 或 FILE_CORRUPT；不可把 JSON 错误正文拼入 ZIP。
- v0.5.129 在读取归档前拒绝非法 Range，并在同一文件句柄上验证 SHA-256、定位和发送，流式读取块为 256 KiB。每个有效 Range 仍需服务端整包摘要验证；目前不提供服务器摘要缓存、差分包或跳过验证的参数。
- 客户端可在**获得当次可信清单并完成实时授权检查之后**，按签名清单中的 SHA-256、文件长度及组件依赖复用已完整校验的本地归档或组件；内容变化、验签失败、版本/通道不匹配或明确拒绝时不可复用。公共组件必须有可信摘要及明确版本依赖。分段下载最终必须验证整包长度和 SHA-256 后再加载。
- 同一文件的多段并行请求可复用 HTTP 连接；并发度宜根据实测动态调整，避免每段服务端整包哈希带来额外磁盘负载。断点续传时必须匹配同一已验签发布 ID、长度和摘要；变化时丢弃旧分段。未验证的临时数据不可加载。

**APP 必须实现：**

- 在 APP 安装包中预置可信 Ed25519 公钥（从主管理员后台签名公钥页面取得）。不能只信任 API 返回的 public_key。
- 标准 Base64 解码 release.manifest，使用预置公钥验证 release.signature 对**原始 manifest 字节**的 Ed25519 签名。
- 校验已签名 manifest 中的 platform、channel、version、min_client、size_bytes 和 sha256。
- 下载 ZIP 后核对 SHA-256、限制危险 ZIP 条目、临时目录解压、安装前备份、安装失败回滚。
- 正常更新禁止退回较旧版本；APP 正在运行的核心文件不得直接无保护地覆盖。

私钥由 PHP sodium 生成并保存在 storage/updates/signing.key，必须定期安全备份。若丢失私钥重新生成，已固定公钥的客户端将不能验证新的更新。

### 客户端版本兼容

`update_check`、`update_manifest`、`update_list`、`update_download` 支持可选参数 `client_version`（应用程序核心版本，与目标更新模块的 `current_version` 分开）。若提供则必须符合当前服务端 `valid_version()` 的版本格式。服务端将版本号与已发布 ZIP 元数据中的 `min_client` 比较：

- `update_check` / `update_manifest`：在原字段基础上追加 `server_protocol_version: 1`，若目标更新包存在且传了 `client_version`，再追加 `client_version`、`minimum_client_version`、`client_upgrade_required` 布尔值。`available` 表示目标版本有更新，不代表当前客户端满足安装要求。
- `update_list`：若客户端提供 `client_version`，每条已发布记录追加同样的兼容性元数据。
- `update_download`：若客户端主动上报低于该包 `min_client` 的版本，返回 HTTP 409、`error_code=CLIENT_UPGRADE_REQUIRED`；先升级 PhoneHub 核心，再下载该扩展。未上报版本的旧客户端仍保持历史行为，不自动封禁。
- 非法 `client_version` 返回 `INVALID_CLIENT_VERSION`。客户端应当显示清晰的升级提示，不应把 409 当成网络或密码错误。正式客户端仍必须自行验签 ZIP，兼容提示不能代替签名。

这里实现的是**兼容提示与已知客户端版本的下载约束**，不是全局强制升级、机器证明或支持多个客户端协议的迁移方案。强制阻断所有未知版本必须等待独立客户端兼容性确认。

## 七、公开下载地址

`GET ?action=scrcpy_download` 与 `GET ?action=main_program_download` 无需认证，分别返回配置的 HTTPS 下载地址与 cache_ttl_seconds（300）。例如：

~~~json
{"ok":true,"download_url":"https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip","cache_ttl_seconds":300}
~~~

实际主程序地址以接口为准。两资源独立 ETag；支持 If-None-Match（含弱 ETag）及 304 无响应体，Cache-Control: public, max-age=300, must-revalidate。缓存过期再请求，失败可使用已验证的上次成功地址并重试。接口不代理或重定向下载；客户端独立验证文件。scrcpy 仅接受 HTTPS ZIP，主程序支持 ZIP/EXE/MSI，禁止 URL 中的凭据、fragment、IP、本地域名及非标准端口。

## 八、公告与反馈

`public_announcements`：未登录 JSON POST `{}`；只返回有效公开公告。`announcements`：Bearer 与 device_id；返回有效公开、全局及客户匹配分组公告。服务器按实际归属筛选，不使用客户端 group_id。每页最多 50 条，默认 ID 降序、before_id / next_before_id；置顶优先时 sort="pinned"，后续使用 next_cursor 作为 cursor，不混用两种分页。

~~~json
{"ok":true,"announcements":[{"id":1,"title":"维护通知","content":"纯文字内容","revision":1,"pinned":false,"starts_at":null,"expires_at":null,"created_at":1796083200,"updated_at":1796083200}],"next_before_id":null}
~~~

时间为 Unix 秒或 null。完整刷新替换本地列表，按 id + revision 识别更新；停用、未开始、过期及不匹配公告应移除。纯文字可换行，不当 HTML 渲染。

反馈仍使用 `feedback_submit`，POST JSON，device_id 必填，content 为 1–2000 字纯文字。成功 HTTP 201 `{"ok":true,"id":1,"message":"反馈已提交"}`。

- 已登录：Bearer 必须有效，自动关联真实账号；每客户每小时 5 次。
- 未登录：完全省略 Authorization 请求头；可选 username（3–64 位英文、数字、下划线或短横线）及 contact（最多 120 字）。账号、联系方式均未经验证，不关联已有客户。每 IP、电脑 ID 各 3 次/小时，全站未登录反馈 100 次/小时，超限 429 FEEDBACK_RATE_LIMIT。被拉黑电脑拒绝提交。来源仅用实际连接 IP，不信任转发头。
- 已提供失效或非法 Bearer 时仍返回 401，不自动降级；客户端应在用户选择未登录反馈时主动省略请求头。其他受保护接口不受影响。
- 不提交密码、密钥或敏感日志；联系方式自愿填写。后台处理备注仅内部可见。

## 九、运行日志

POST ?action=log_upload：

~~~json
{"device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","level":"error","event":"adb_disconnect","message":"设备连接断开"}
~~~

POST ?action=log_batch：

~~~json
{"device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","logs":[{"level":"info","event":"app_start","message":"应用启动"},{"level":"error","event":"adb_disconnect","message":"设备断开"}]}
~~~

限制：level=debug/info/warn/error，event 限 1–64 个英文字母、数字、下划线、点或横线；message 长度 1–2000 UTF-8 字节；每批 1–50 条，每账号最多 1000 条/小时，整次 JSON 不超过 64 KiB。服务器对常见令牌/密码文本进行二次脱敏，但 APP 仍须先移除原始敏感信息；不得上传账号密码、令牌、联系人、私信正文等。

## 十、AI 接口

AI 默认由服务器中转，APP 不需要也不应该拿到服务器 DeepSeek Key。主管理员在后台「AI 接口管理」配置服务器 Key、默认模型和额度。默认模型为 `deepseek-flash`，请求固定发往 `https://api.deepseek.com/chat/completions`，不允许客户端自定义 URL、Host 或代理地址，防止 SSRF。

### 10.1 查询 AI 可用状态

`POST ?action=ai_status`，仅需通用的 `device_id` 和 Bearer Token。响应不包含任何密钥：

~~~json
{
  "ok": true,
  "enabled": true,
  "provider": "deepseek",
  "default_model": "deepseek-flash",
  "server_mode_available": true,
  "allowed_models": ["deepseek-flash", "deepseek-v4-pro"],
  "max_tokens": 4096,
  "requests_per_minute": 10,
  "daily_limit": 100,
  "daily_used": 2,
  "daily_remaining": 98
}
~~~

当 AI 已开放时，只返回值为 `true` 的权限布尔项：例如服务器模式不可用则省略 `server_mode_available`，客户端自带 Key 未开放则省略 `client_key_allowed`；不再向客户端透露服务器是否存有 API Key（移除 `server_key_configured`）。当 AI 全部关闭时只返回 `{"ok":true}`，不会输出模型列表或隐藏的可用功能。客户端应按字段存在且严格等于 `true` 判断能力。AI 请求仍由服务器逐次检查权限。

### 10.2 默认服务器中转

`POST ?action=ai_chat`。客户端不传 API Key，默认 `credential_mode=server`：

~~~json
{
  "device_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "credential_mode": "server",
  "messages": [
    {"role": "system", "content": "你是一个专业的软件助手。"},
    {"role": "user", "content": "帮我解释这个错误。"}
  ],
  "max_tokens": 2048,
  "temperature": 0.7,
  "top_p": 1,
  "thinking": "disabled"
}
~~~

成功响应采用 DeepSeek OpenAI 兼容 Chat Completions JSON 格式（包含 `choices`、`usage` 等字段）。APP 读取 `choices[0].message.content`。当前版本只支持非流式，`stream=true` 会返回 `STREAM_UNSUPPORTED`。

### 10.3 客户端自带 Key（BYOK，可选）

只有同时满足以下条件才允许：
1. 主管理员在「AI 接口管理」打开全局「允许客户端自带 Key」。
2. 主管理员在客户账号编辑页对该客户单独勾选「允许该客户自带 Key」。
3. 客户 AI 功能已开启、账号有效且额度未用尽。

APP 先调用 `ai_status` 检查 `client_key_allowed=true`，然后才可发送：

~~~json
{
  "device_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "credential_mode": "client",
  "api_key": "客户自己在本地配置的 DeepSeek Key",
  "messages": [
    {"role": "user", "content": "你好"}
  ]
}
~~~

BYOK Key 仅随当前 HTTPS 请求转发给 DeepSeek，不写入 PhoneHub 数据库、日志或审计记录，也不会返回给客户端。建议 APP 安全保存在系统凭据库中。客户端不能指定 Provider、模型、URL 或代理；仍使用后台选定的模型。全局开关关闭或客户未获单独授权时，服务端返回 `CLIENT_KEY_FORBIDDEN`，即使客户端绕过界面自行提交 Key 也无效。

### 10.4 服务端安全与限额

- 服务端 Key 使用 PHP sodium secretbox 加密后存入设置表；加密主密钥位于 `storage/ai-master.key`，权限限制为仅服务器用户可读。数据库和该主密钥文件必须一起备份。主密钥丢失时不会自动生成替代密钥，以免原 Key 永久无法解密。
- DeepSeek Provider 和 HTTPS API URL 固定，客户端不能构造任意 URL；TLS 证书校验开启、禁止重定向。
- 每客户默认每分钟最多 10 次、每天最多 100 次；客户额度可在授权编辑页调整，0 表示关闭。主管理员可调整服务器最大输出 Token（256–8192）。
- 每次调用先校验客户启用状态、授权有效期、AI 总开关、客户 AI 权限、Key 模式权限和额度；数据库锁避免并发请求绕过限额。DeepSeek 上游请求固定开启 `safety_check.level=high`，客户端不能关闭。
- 消息最多 40 条；单条最多 32 KiB、总内容最多 128 KiB；整个 AI JSON 请求最多 256 KiB；上游响应最多 4 MiB；连接超时 10 秒、总超时 90 秒。
- 不保存 Prompt、Completion、客户端 Key 或服务器 Key。只记录客户、设备、模式、模型、状态、HTTP 状态、Token 用量与耗时；服务商错误响应不原样透传。
- AI 接口不提供流式传输；如后续 APP 需要 SSE，再单独增加带限额的流式代理。

常见 AI 错误码：`AI_DISABLED`（未开放）、`AI_NOT_CONFIGURED`（服务器 Key 未配置）、`CLIENT_KEY_FORBIDDEN`（BYOK 未获双重授权）、`AI_RATE_LIMIT`（每分钟限额）、`AI_DAILY_LIMIT`（每日额度）、`AI_UPSTREAM_AUTH`（上游 Key 无效）、`AI_UPSTREAM_RATE_LIMIT`（服务商限流）、`AI_UPSTREAM_UNAVAILABLE`（上游不可用）。

## 十一、错误处理与接入顺序

400 参数错误；401 会话失效（清空令牌并重新登录）；403 权限、设备或额度不允许；404 资源不存在；409 版本或状态冲突；413 请求过大；416 Range 无效；429 限流；503 服务繁忙。使用 error_code 区分具体原因，不能把所有错误当作密码错误。新客户端可先复用 login_core 与 login_bootstrap；缺少初始化快照时使用 client_heartbeat.batch 或分项检查。非必要公告及下载地址异步加载，必要核心版本检查不得延后。运行期间按心跳间隔核验，实际操作包和更新 ZIP 下载重新鉴权，退出时 logout。

服务端 CI 覆盖协议、权限、签名和数据库行为，不代表桌面客户端真实安装、生产网络与回滚已验收。

### 登录性能验收

开启服务端 `PHONEHUB_PERF_SAMPLE_PERCENT`（1–100；默认关闭）后，脱敏日志记录 connect_ms、auth_ms、password_ms、transaction_ms、login_core_ms、login_bootstrap_ms、package_ms、response_ms、db_ms、queries、total_ms。前两项新增登录清单/快照计时自 v0.5.129 提供；不记录账号、密码、令牌、设备指纹或完整响应。服务端计时不包含客户端网络往返、TLS、ZIP 下载、摘要复核、手机识别和 UI 加载。应分别测量冷启动、已有可信核心复用、旧接口回退及同代理分段下载，不能仅用 PHP 耗时宣称整体启动速度提升。
