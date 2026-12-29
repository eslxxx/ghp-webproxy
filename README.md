# Web Proxy

一个自写的轻量网页代理：打开首页输入网址即可通过代理访问，支持登录表单（Cookie / CSRF / POST），适合自用或小范围使用。

> 说明：这不是把某个网站完整镜像的官方站点，而是路径前缀式反向代理（`/p/<目标URL>`）。它会改写 HTML/CSS 中的链接，并注入运行时脚本处理 `fetch`、XHR、表单提交和点击链接。

## 功能

- 首页输入网址直接访问
- 路径式代理 `/p/https://github.com/...`，相对链接会自动留在代理内
- 改写 HTML/CSS 链接，注入 shim 处理 fetch、XHR、表单、点击、sendBeacon、EventSource
- 服务端按浏览器会话保存目标网站 Cookie，支持登录表单和 CSRF
- 自动跟随重定向，支持 Range 下载
- 拦截内网/本机地址（SSRF 防护）
- 二进制响应流式转发，不落地保存文件

## 快速开始

需要 Python 3.10+。

```bash
python3 -m venv venv
. venv/bin/activate
pip install -r requirements.txt

export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export HOST=127.0.0.1
export PORT=8090

gunicorn -w 1 -k gthread --threads 16 \
  -b 127.0.0.1:8090 --no-control-socket app:app
```

打开 `http://127.0.0.1:8090/`。

生产环境建议放在 HTTPS 反向代理后面。例如 Caddy：

```
example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8090
}
```

`COOKIE_SECURE=1`（默认）时站点必须通过 HTTPS 访问，否则会话 Cookie 不会生效；本地 HTTP 调试可设置 `COOKIE_SECURE=0`。

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SECRET_KEY` | 随机生成 | Flask 会话签名密钥；生产环境请固定设置 |
| `HOST` | `127.0.0.1` | 监听地址（仅 `python app.py` 时使用） |
| `PORT` | `8090` | 监听端口 |
| `COOKIE_SECURE` | `1` | 是否只通过 HTTPS 发送会话 Cookie |
| `ALLOW_PRIVATE_TARGETS` | `0` | 设为 `1` 时允许解析到内网 IP 的目标；某些 PaaS 通过内部 DNS/代理出网时需要。会降低 SSRF 防护，仅在信任的部署环境中使用 |

## PaaS / 容器部署

启动命令（也写在 `start.sh` 和 `Procfile` 中）：

```sh
sh start.sh
```

等价于：

```sh
gunicorn -w 1 -k gthread --threads 16 \
  -b "0.0.0.0:${PORT:-8090}" \
  --no-control-socket app:app
```

- 平台如果设置了 `PORT`，会自动使用该端口；否则默认 `8090`。
- 保持实例数 / worker 数为 1，因为会话保存在进程内存中。
- 建议设置 `SECRET_KEY` 为固定的随机值；不设置也能启动，但每次重启后需要重新登录。
- 平台提供 HTTPS 时保持 `COOKIE_SECURE=1`；纯 HTTP 调试可设为 `0`。
- 也可以直接使用仓库里的 `Dockerfile` 构建容器。

## 部署提示

- 使用 systemd 托管 gunicorn，并设置 `Restart=always`。
- 前面放 Caddy/Nginx 负责 HTTPS 和压缩。
- 该代理本身没有访问控制，任何人知道地址都能使用；公开部署前请自行加密码/访问控制或限制来源。
- 不要用 root 运行；创建一个专用系统用户。
- 会话和 Cookie 保存在内存中，服务重启后需要重新登录。

## 已知限制

- 复杂 JS 站点可能不兼容；WebSocket 未代理。
- Passkey / Google OAuth 等绑定 origin 的登录方式可能失败；第三方网站登录建议使用用户名密码 + TOTP。
- 代理服务器能看到经过它的流量（包括目标网站 Cookie 和表单内容），只应部署在你信任的服务器上。
- 内网地址拦截基于 DNS 解析结果，不是完整的安全边界。
- 没有访问控制、没有持久化会话、没有多进程共享会话（请保持单 worker + 多线程）。

## 文件结构

```
app.py                 Flask 应用
templates/             页面模板
requirements.txt       Python 依赖
.env.example           环境变量示例
```

## License

未指定。使用前请自行确认。
