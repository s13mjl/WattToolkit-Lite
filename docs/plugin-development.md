# 加速插件开发文档

WattToolkit-Lite 支持安装**声明式 JSON 插件**来添加自定义的加速域名与分级条目。
插件只是数据，不会执行任何代码：加载器解析 JSON 后，会把它转换成与官方加速清单相同的数据结构，
因此两个界面（原生 / 浏览器）的加速树、勾选状态与代理引擎会自动支持插件条目。

> 官方在线清单仍然只包含 Steam 与 GitHub；插件是添加其它域名的唯一方式。

## 安装与生效

把插件放到应用数据目录的 `plugins` 下（任选一种形式）：

- 目录形式（推荐）：`%LOCALAPPDATA%\WattToolkit-Lite\plugins\<任意目录名>\plugin.json`
- 单文件形式：`%LOCALAPPDATA%\WattToolkit-Lite\plugins\<任意名称>.json`

示例：

```
%LOCALAPPDATA%\WattToolkit-Lite\plugins\
  com.example.demo\
    plugin.json
```

- 重启程序后生效（启动加载清单时会扫描插件目录）。
- 加载成功时会在 `%LOCALAPPDATA%\WattToolkit-Lite\logs\app.log` 记录
  `加速插件 <name>（<id>）已加载`；某个插件无效时只记录警告并跳过，不影响官方清单和其它插件。
- 插件贡献的分组会出现在加速树的「平台加速」与「服务」页面中，可直接勾选/取消。
- 可复制的完整示例：[examples/plugins/demo/plugin.json](examples/plugins/demo/plugin.json)。

## 最小示例

```json
{
  "schemaVersion": 1,
  "id": "com.example.demo",
  "name": "示例插件",
  "groups": [
    {
      "name": "示例分组",
      "items": [
        {
          "id": "example",
          "name": "Example",
          "domains": ["example.com", "*.example.com"]
        }
      ]
    }
  ]
}
```

这个条目没有指定 `forward`：命中后会按程序设置里的 DNS / DoH 解析 `example.com` 并直连
（仍然可以绕过系统 DNS 污染），上游 TLS 使用与官方普通条目相同的行为。

## 文件结构

```
PluginManifest
└─ groups: PluginGroup[]
   └─ items: PluginItem[]        （递归，可嵌套 items 形成分级结构）
```

所有 JSON 字段使用 camelCase；**未知字段会导致解析失败**（便于发现拼写错误），
解析/校验失败的插件会被跳过并在日志里写明原因。文件必须是 UTF-8（可带 BOM），
大小上限 1 MiB。

### 根对象 `PluginManifest`

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `schemaVersion` | number | 否 | 默认 `1`，当前只接受 `1` |
| `id` | string | 是 | 插件唯一标识；允许字母、数字、`.`、`_`、`-`，最长 128 字符。也是条目 ID 的命名空间 |
| `name` | string | 是 | 插件显示名，用于重名分组提示 |
| `version` | string | 否 | 插件版本，仅用于日志 |
| `description` | string | 否 | 插件说明 |
| `author` | string | 否 | 作者 |
| `homepage` | string | 否 | 主页 |
| `order` | number | 否 | 多插件之间的顺序，越小越靠前，默认 `0`；相同时按 `id` 排序 |
| `groups` | array | 是 | 至少一个分组 |
| `$schema` | string | 否 | 可选，JSON Schema 引用，加载器忽略 |

### 分组 `PluginGroup`

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | string | 是 | 加速树顶层分组名。与已有分组（含官方分组或其它插件）重名时自动显示为 `原名称 (插件名)` |
| `order` | number | 否 | 分组排序字段（当前界面按清单顺序展示，插件分组追加在官方分组之后） |
| `iconUrl` | string | 否 | 图标地址（预留） |
| `items` | array | 是 | 至少一个条目 |

### 条目 `PluginItem`

| 字段 | 类型 | 必填 | 默认 | 说明 |
|---|---|---|---|---|
| `id` | string | 否 | 自动生成 | 插件内唯一 ID；允许字母、数字、`.`、`_`、`-`。省略时按内容生成稳定的 16 位十六进制 ID。建议显式填写，改名/改域名时勾选状态不丢 |
| `name` | string | 是 | — | 条目显示名 |
| `domains` | string[] | 规则必填 | `[]` | 匹配的域名/URL 规则（见下文）。为空且有 `items` 时表示**分类容器** |
| `listenDomains` | string[] | 否 | 由 `domains` 推导 | 写入 Hosts 的主机名（仅 Hosts 模式使用）；只能是不含通配符、协议、路径的主机名 |
| `forward` | string | 否 | — | 上游目标：IP 地址（固定地址）或主机名（别名）。不能带协议/路径 |
| `ipAddress` | string[] | 否 | `[]` | 额外的固定上游 IP 候选（仅普通条目），与 `forward` 的 IP 一起按顺序尝试，`ipAddress` 列出的地址优先 |
| `port` | number | 否 | `443` | 目标端口（Redirect 条目使用；不能为 0） |
| `proxyType` | string | 否 | `"normal"` | `normal` 或 `redirect`（也接受 `local` / `Redirect`）。`redirect` 必须提供 `forward`，会把请求转发到该目标主机与端口 |
| `sni` | string | 否 | — | 替身上游 TLS SNI 模板，见「SNI 与 User-Agent 模板」 |
| `userAgent` | string | 否 | — | 替换发往上游的 `User-Agent` 模板，`${origin}` 替换为客户端原始 UA |
| `ignoreCert` | boolean | 否 | `false` | 容忍上游证书名称不匹配（仅放宽名称校验，证书链仍校验） |
| `checked` | boolean | 否 | `true` | 叶条目默认是否勾选。设置文件已有勾选记录时以记录为准 |
| `order` | number | 否 | 声明顺序 | 顶层条目排序，越小越靠前；插件条目基础偏移为 `10000`，默认排在官方条目之后 |
| `items` | array | 否 | `[]` | 子条目（分类容器或 URL 路径规则，见下文） |

## 域名规则

`domains` 每项去掉首尾空白并转为小写，支持三种形式：

| 形式 | 示例 | 说明 |
|---|---|---|
| 主机名 | `example.com` | 精确匹配该域名 |
| 通配符主机 | `*.example.com` | 匹配一层子域（`www.example.com`），`*` 不跨过 `.` |
| URL 规则 | `https://example.com/private` | 用于**子条目**，按完整 URL 前缀匹配（可写 `*`，例如 `https://example.com/*/discussions`） |

不允许包含空白、`;` 或控制字符；`*.` 只能出现在最前面。

## 分级结构

`items` 有两种用途，可同时出现在同一插件里：

### 1. 分类容器（无 `domains`）

没有 `domains`、只带 `items` 的条目在界面里是一行可展开的容器，仅用于分组展示：

```json
{
  "name": "AI 工具",
  "items": [
    { "id": "aa", "name": "Artificial Analysis", "domains": ["artificialanalysis.ai"] },
    { "id": "other", "name": "其它站点", "domains": ["other.example"] }
  ]
}
```

代理引擎会把容器下的子条目提升为顶层规则（与官方清单的无域名容器行为一致）。
容器条目不能设置 `forward` / `ipAddress` / `port` / `proxyType` / `sni` / `userAgent` / `ignoreCert` / `listenDomains`。

### 2. 命中父域名后的路径/子域细化规则（父条目带 `domains` 且有 `items`）

父条目先按自身 `domains` 命中；随后按声明顺序把请求的**完整 URL**
（`https://主机[:端口]/路径?查询`，不含 scheme 时按 `主机[:端口]/路径?查询`）
与每个子条目的 `domains` 做前缀匹配，**第一个命中的子条目替换父条目**，
子条目自己的 `forward` / `sni` / `userAgent` / `ignoreCert` / `proxyType` 随之生效：

```json
{
  "id": "parent",
  "name": "Example",
  "domains": ["example.com"],
  "forward": "example.com",
  "items": [
    {
      "id": "private",
      "name": "私有路径",
      "domains": ["https://example.com/private"],
      "forward": "mirror.example.net",
      "sni": "cdn.example.net",
      "ignoreCert": true
    }
  ]
}
```

因此**子条目的 `domains` 应写成完整 URL 形式**（`https://主机/路径`），与官方清单的写法一致。
嵌套层级上限为 8 层。

## 上游转发行为

命中条目后，上游连接由该条目的字段共同决定（与官方清单的 `IDomainConfig` 语义一致）：

- **不填 `forward`**：用程序设置里的 DNS 或 DoH 解析原域名并直连；优先不带 SNI 握手，失败后回退用域名作为 SNI。
  适合只是 DNS 被污染、但直连可达的站点。
- **`forward` 是 IP**（如 `203.0.113.10`，可在 `ipAddress` 里再列备用 IP，`ipAddress` 优先尝试）：
  直接拨号到这些固定地址，按顺序尝试；TLS 证书仍按域名 / `sni` 校验（`ignoreCert` 可放宽名称校验）。
  适合 DNS 污染、且真实 IP 可达的站点。
- **`forward` 是主机名**（如 `mirror.example.net`）：先解析该别名并把连接拨到别名地址，
  但证书与 SNI 仍按原请求域名 / `sni` 处理。适合 CDN 别名或自建反代地址。
- **`sni`**：指定时用替身 SNI 握手；`ignoreCert` 通常配合替身 SNI 使用。
- **`proxyType: "redirect"`**：请求目标被改写到 `forward:port`，路径与查询保持不变（高级用法，对应官方 `ProxyType.Redirect`）。

### SNI 与 User-Agent 模板

- `sni` 支持模板替换（不区分大小写）：
  - `@domain` → 目标主机名（发生 Redirect 时为目标主机）
  - `@random` → 当前毫秒计数（系统启动以来的毫秒数）
  - `@ipaddress` → 当前尝试的上游端点 IP（每个端点单独展开）
- `userAgent` 中的 `${origin}` → 客户端原始 `User-Agent`（不区分大小写，多处出现都会替换）。

## 各加速模式下的生效方式

| 模式 | 使用的字段 | 说明 |
|---|---|---|
| Hosts 文件 | `listenDomains`（默认由非通配符 `domains` 推导） | 只有 `listenDomains` 中的主机名会被写入 hosts；`*.example.com` 不会自动展开，需要覆盖子域时请把子域写进 `listenDomains` 或 `domains` |
| DNS 拦截（WinDivert） | 顶层 `domains` 模式 | 按 `pattern_matches` 匹配 DNS 查询并应答回环地址，`*.example.com` 支持一层子域 |
| PAC 代理 | 顶层 `domains` 模式 | 每个模式生成一条 `shExpMatch(host, ...)` 规则返回 `PROXY`，其余 `DIRECT` |
| 系统代理 | 顶层 `domains` 模式 | 全局经本地代理，命中插件/官方清单的域名按对应规则加速；未命中域名只做普通转发 |

只有顶层条目（含分类容器被提升后的子条目）的 `domains` 会进入 PAC / DNS 拦截 / 域名匹配集合；
带 `domains` 的子条目作为路径细化规则仅在父条目命中后参与匹配。

## ID 与勾选状态

- 条目在程序内的最终 ID 为 `plugin:<插件id>:<条目id>`，与官方条目及不同插件之间不会冲突。
- 省略条目 `id` 时，生成的 ID 是对 `插件 id + 声明位置 + 名称 + domains + forward` 的稳定哈希；
  修改这些内容会得到新 ID（旧勾选状态失效），需要长期保留勾选状态时请显式填写 `id`。
- 勾选状态保存在设置文件的 `support_proxy_services_status` 中：
  - 还没有保存过任何勾选时，按条目的 `checked`（默认 `true`）决定；
  - 一旦保存过勾选，新增（或新安装）的条目默认未勾选，需要在界面中勾选启用。
- 卸载插件（删除其文件/目录）后重新启动即可；残留的旧 ID 在设置里会被忽略。

## 排序与重名

- 插件按根 `order`（再按 `id`）排序，插件分组追加在官方分组之后。
- 顶层条目按 `order` 排序（未填写按声明顺序），插件条目的有效排序值为 `10000 + order`；
  与官方条目域名重叠时，排序靠前（`order` 更小）的条目优先命中。
- 分组名必须全局唯一：重名时自动重命名为 `原名称 (插件名)`，仍冲突则追加序号，并在日志中警告。

## 校验与排查

插件无效时会在 `%LOCALAPPDATA%\WattToolkit-Lite\logs\app.log` 中记录 `插件 <路径> 无效：<原因>`，
常见原因：

- JSON 语法错误或字段拼写错误（未知字段会被拒绝）
- `id` 含非法字符、`name` 为空、`groups`/`items` 为空
- 规则条目既没有 `domains` 也没有 `items`
- 容器条目设置了加速字段
- `domains` 格式非法（含空格、`;`、非法通配符等）
- `forward` 带协议/路径，或 `ipAddress` 不是合法 IP
- `proxyType: "redirect"` 却没有 `forward`；`port` 为 0
- 插件内条目 `id` 重复；嵌套超过 8 层；文件超过 1 MiB
- `schemaVersion` 不是 1；多个文件声明了相同的插件 `id`（保留按路径排序的第一个）

## 安全说明

- 插件是纯声明式数据，加载器不执行脚本、不加载动态库，也没有网络请求。
- 但插件可以决定域名被转发到哪个上游地址、使用什么 SNI/User-Agent，请只安装可信来源的插件。
