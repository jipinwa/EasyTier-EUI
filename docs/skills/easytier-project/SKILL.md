---
name: "easytier-project"
description: "Quickly locate and read files in the EasyTier-EUI project using Glob + Read + SearchCodebase. Invoke when user asks to find, read, or modify any file in this project. Uses glob for file name patterns, Read for file contents, SearchCodebase for semantic code search."
---

# EasyTier-EUI 项目操作指南

## 项目结构

```
<项目根>/
├── frontend/                  # 前端项目（Vue 3 + Vite）
│   ├── src/
│   │   ├── views/             # 页面组件
│   │   │   ├── Nodes.vue      # 节点管理页面
│   │   │   ├── Config.vue     # 配置管理页面
│   │   │   ├── Broadcast.vue  # 通用广播中继 / 二层发现页面
│   │   │   ├── Stun.vue       # STUN / 端口转发页面
│   │   │   ├── Settings.vue   # 设置页面
│   │   │   └── ...
│   │   ├── components/        # 通用组件
│   │   ├── config/            # 配置文件
│   │   │   ├── menu.js        # 菜单与页面注册
│   │   │   └── storage-keys.js # localStorage key 定义
│   │   ├── utils/             # 工具函数
│   │   │   ├── api.js         # API 请求
│   │   │   ├── iconHelper.js  # MDI 图标注册
│   │   │   └── poller.js      # 轮询器
│   │   ├── locales/           # 5 语言文案（zh-CN / zh-TW / en-US / de-DE / fr-FR）
│   │   └── styles/            # 样式文件
│   │       └── glass-effect.css # 毛玻璃效果
│   └── package.json
├── backend/                   # Python 后端（CGI / 桌面 / fnOS / Android 共用）
│   ├── actions/               # HTTP action，路由为 actions.<模块>.<函数>
│   │   ├── broadcast.py       # 广播中继管理接口
│   │   └── ...
│   ├── broadcast_relay.py     # 通用 UDP 广播/组播中继引擎 + 独立守护进程
│   ├── locales/               # 后端 5 语言错误文案
│   ├── main_noui.py           # Linux / CGI / fnOS 入口（含 --broadcast-daemon）
│   ├── main_desktop.py        # Windows / macOS 桌面入口（pywebview）
│   └── build_core.py          # PyInstaller 打包参数（hidden-import 需含广播模块）
├── android/                   # Android 壳（Chaquopy + WebView）
├── docs/release-notes/        # Release / 更新页面用的 Markdown 说明
├── build.sh                   # fnOS fpk 打包（前端 + wheels + 内核 + fnpack）
├── README.md
└── CHANGELOG.md               # 顶部段落会自动成为 Release notes / 更新页面内容
```

## 文件操作流程

当需要查找或修改文件时，按以下顺序操作：

1. **Glob** — 按文件名模式查找文件（如 `*.vue`, `*.js`, `*.css`）
2. **Read** — 读取文件内容，确认代码结构
3. **SearchCodebase** — 按语义搜索代码片段（如 "节点列表渲染", "localStorage 存储"）
4. **Edit** — 精确修改文件内容

## 技术栈

- **前端框架**: Vue 3 + script setup
- **构建工具**: Vite
- **UI 组件库**: Varlet UI
- **图标**: @mdi/js, @mdi/light-js, @jamescoyle/vue-icon
- **样式方案**: CSS 自定义属性（CSS Variables），支持暗色模式（html.dark）

## 暗色模式

暗色模式通过 `<html>` 标签上的 `dark` class 控制：

```css
html.dark .selector {
  /* 暗色模式样式 */
}
```

## 移动端适配

使用 `@media (max-width: 767px)` 进行移动端适配，移动端专用元素用 `.mobile-only-switch` class，PC 端隐藏用 `.mobile-hidden`。
