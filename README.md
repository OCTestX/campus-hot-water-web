# 校园热水机 Dt 网页端

wt.octest.top 源码。Cloudflare Pages Git 集成自动部署（推 main 即上线）。
- index.html 单文件界面，_worker.js 同源转发 /api/devices、/api/action 到 FC
- meta.json 更新检测/公告（客户端与网页收件箱共用）
- app.apk 客户端下载（发新版时替换此文件并同步改 meta.json 版本号）

部署：推 main 自动上线（Cloudflare Pages Git 集成，项目 campus-hot-water-web）。
