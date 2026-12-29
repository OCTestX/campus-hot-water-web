# 校园热水机 Dt 网页端

wt.octest.top 源码。Cloudflare Pages Git 集成自动部署（推 main 即上线）。
- index.html 页面结构（216 行），app.css 样式，app.js 逻辑；_worker.js 同源转发 /api/devices、/api/action 到 FC
- 缓存：index.html 引用 app.css/app.js 时带内容哈希版本号（?v=<sha256 前 10 位>），_headers 给两者设一年 immutable 缓存。内容不变版本号不变，浏览器直接复用缓存不发请求；改完 app.js/app.css 必须运行 `python3 update-version.py` 更新哈希，否则浏览器会一直用旧缓存
- CSP：script-src/style-src 只允许本站文件，无 unsafe-inline；公告等外部数据一律 textContent 渲染
- meta.json 更新检测/公告（客户端与网页收件箱共用）
- app.apk 客户端下载（发新版时替换此文件并同步改 meta.json 版本号）

部署：推 main 自动上线（Cloudflare Pages Git 集成，项目 campus-hot-water-web）。
