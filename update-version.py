#!/usr/bin/env python3
"""改完 app.js / app.css 后运行：按内容哈希更新 index.html 里的 ?v= 版本号。
版本号不变 = 内容没变，浏览器复用 immutable 缓存；内容变了哈希就变，强制拉新版。"""
import hashlib, pathlib, re
root = pathlib.Path(__file__).parent
index = root / 'index.html'
html = index.read_text()
for name in ('app.css', 'app.js'):
    h = hashlib.sha256((root / name).read_bytes()).hexdigest()[:10]
    html, n = re.subn(rf'({re.escape(name)}\?v=)[0-9a-f]+', rf'\g<1>{h}', html)
    assert n == 1, name
    print(name, h)
index.write_text(html)
