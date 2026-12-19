# WattToolkit-Lite 插件收录

本分支（`plugins`）仅用于收录 WattToolkit-Lite 的声明式 JSON 加速插件，不包含主程序源代码；主程序详见 `main` 分支。

## 已收录插件

完整列表见 [PLUGINS.md](PLUGINS.md)（一行一个插件）。

## 目录结构

```text
plugins/
  <插件目录>/
    plugin.json
PLUGINS.md
```

## 安装插件

1. 将 `plugins/<插件目录>/plugin.json` 复制到 `%LOCALAPPDATA%\WattToolkit-Lite\plugins\<插件目录>\plugin.json`（也可以直接把 `.json` 文件放在该 `plugins` 目录下）。
2. 打开 WattToolkit-Lite 的「插件」页，点击右上角「重新加载」。
3. 到「平台加速」或「服务」中勾选对应条目，然后重启加速（如果加速正在运行）即可生效。

## 收录新插件

1. 在 `plugins/<插件目录>/plugin.json` 添加插件清单（插件 ID 建议使用反向域名，如 `com.example.site`）。
2. 在 [PLUGINS.md](PLUGINS.md) 中追加一行记录。
3. 提交并推送本分支。

## 开发文档

- 插件开发文档：https://github.com/s13mjl/WattToolkit-Lite/blob/main/docs/plugin-development.md
- 示例插件：https://github.com/s13mjl/WattToolkit-Lite/blob/main/docs/examples/plugins/demo/plugin.json

## 安全说明

插件只包含声明式 JSON 数据，不执行代码。使用前请自行检查其中的域名、转发目标、SNI、User-Agent、证书校验选项等配置；插件通过修改域名解析/转发来加速访问，请确保符合当地法律法规及网站服务条款。
