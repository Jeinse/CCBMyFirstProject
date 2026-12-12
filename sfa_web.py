#!/usr/bin/env python3
"""给原有 sfa_sub.py 提供独立的 HTTP 入口，仅供个人订阅站点使用。

与 sfa_sub.py 放在同一目录。只在 alwaysdata 的 /sfa 站点设置
User program，命令为 python /home/jingbu/app/sfa_web.py serve。
在 SSH 里运行 python3 ~/app/sfa_web.py check 或 verify。
程序不启动 HY2，不写入节点配置，也不重置订阅密码。
"""
import argparse
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import sys
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sfa_sub as sub

if Path(sub.__file__).resolve() != (HERE / "sfa_sub.py").resolve():
    raise SystemExit("请把 sfa_web.py 放在原来的 sfa_sub.py 旁边。")


def application(env, respond):
    # 只将原订阅路径和读取方法交给原有认证函数。
    if (env.get("PATH_INFO") not in (sub.PATH, "/profile.json")
            or env.get("REQUEST_METHOD") not in ("GET", "HEAD")
            or env.get("QUERY_STRING") or env.get("HTTP_TRANSFER_ENCODING")
            or env.get("CONTENT_LENGTH") not in (None, "", "0")):
        respond("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
        return [b""]
    return sub.application(env, respond)


class LimitedHandler(WSGIRequestHandler):
    timeout = 8

    def log_message(self, fmt, *args):
        # 不在站点日志中写入 URL、请求头、认证信息和响应内容。
        pass

    def log_request(self, code="-", size="-"):
        print("SFA HTTP", code, file=sys.stderr, flush=True)

    def parse_request(self):
        if not super().parse_request():
            return False
        if (any("_" in name for name in self.headers)
                or any(len(self.headers.get_all(name, [])) > 1 for name in
                       ("Host", "Authorization", "X-Forwarded-Proto", "Content-Length"))):
            self.send_error(400)
            return False
        return True


class SubscriptionServer(WSGIServer):
    allow_reuse_address = True
    request_queue_size = 8

    def server_bind(self):
        # 没有必要反向解析托管平台分配的内部 IPv6，否则冷启动可能等候 DNS。
        socketserver.TCPServer.server_bind(self)
        self.server_name = sub.HOST
        self.server_port = self.server_address[1]
        self.setup_environ()


def build_server(ip, port):
    addr = ipaddress.ip_address(ip)
    class BoundServer(SubscriptionServer):
        address_family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    srv = BoundServer((str(addr), port), LimitedHandler)
    srv.set_app(application)
    return srv


def serve():
    ip = os.environ.get("IP", "").strip().strip("[]")
    port = os.environ.get("PORT", "")
    if not ip or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise SystemExit("缺失有效 IP 或 PORT。serve 只填入 User program 的 Command，请勿在 SSH 手动运行。")
    with build_server(ip, int(port)) as srv:
        print("SFA subscription HTTP ready. Port", srv.server_port, file=sys.stderr, flush=True)
        srv.serve_forever()


def local_request(pw=None):
    env = {
        "REQUEST_METHOD": "GET", "HTTP_HOST": sub.HOST, "PATH_INFO": sub.PATH,
        "HTTP_X_FORWARDED_PROTO": "https", "wsgi.url_scheme": "http",
    }
    if pw is not None:
        env["HTTP_AUTHORIZATION"] = sub.auth(pw)
    result = {}
    def start(status, headers):
        result.update(code=int(status.split()[0]), headers=dict(headers))
    data = b"".join(application(env, start))
    return result["code"], result["headers"].get("WWW-Authenticate"), data


def check():
    pw = sub.password()
    raw = sub.PROFILE.read_bytes()
    data = json.loads(raw)
    if not data.get("inbounds") or not data.get("outbounds"):
        raise SystemExit("配置文件不完整，请先运行原 sfa_sub.py 生成配置。")
    code, prompt, body = local_request()
    if code != 401 or prompt != sub.challenge(pw) or body:
        raise SystemExit(f"本地匿名测试失败，返回 {code}。未连接外网。")
    code, _, body = local_request(pw)
    if code != 200 or not hmac.compare_digest(raw, body):
        raise SystemExit(f"本地认证测试失败，返回 {code}。未连接外网。")
    print("本地正常：匿名 401，认证 200，配置内容一致。", flush=True)
    return pw, raw


def fetch(pw=None):
    # 不跟随跳转。核对同一部署的认证质询后才会发送 Basic 密码。
    conn = http.client.HTTPSConnection(sub.HOST, timeout=35, context=ssl.create_default_context())
    try:
        headers = {"Cache-Control": "no-cache", "Accept-Encoding": "identity"}
        if pw is not None:
            headers["Authorization"] = sub.auth(pw)
        conn.request("GET", sub.PATH, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.getheader("WWW-Authenticate"), resp.read(256 * 1024)
    finally:
        conn.close()


def verify():
    pw, raw = check()
    print("核对外部 HTTPS 入口……", flush=True)
    code, prompt, body = fetch()
    if code != 401 or prompt != sub.challenge(pw):
        if code in (502, 503, 504):
            info = "请看 /sfa 站点的 Logs 中是否有 SFA subscription HTTP ready 和启动异常。"
        elif code == 404:
            info = "请确认站点地址含 /sfa，且请求交给了这个站点。"
        elif code == 200:
            info = "入口未返回预期的认证要求，请检查路由和缓存。如果配置被公开，请停用站点并更换密钥。"
        else:
            info = "检查站点地址、缓存及原订阅脚本。"
        raise SystemExit(f"匿名 HTTP {code}，未发送密码。{info}")
    code, _, body = fetch(pw)
    if code != 200 or not hmac.compare_digest(body, raw):
        raise SystemExit(f"认证后 HTTP {code}，未验证到原配置。请检查认证头转发或缓存。")
    print("HTTPS 验证通过。只把下一行粘贴到自己的 SFA 远程配置，切勿公开。")
    print(f"https://{sub.USER}:{pw}@{sub.HOST}{sub.PATH}")


def main():
    parser = argparse.ArgumentParser(description="SFA 订阅站点入口与检查")
    parser.add_argument("mode", choices=("check", "serve", "verify"), nargs="?", default="check")
    mode = parser.parse_args().mode
    {"serve": serve, "check": check, "verify": verify}[mode]()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except FileNotFoundError as exc:
        sys.exit(f"缺少文件 {exc.filename}。请确认启动文件与原脚本同目录，且原配置已生成。")
    except TimeoutError:
        sys.exit("等待超时。请查看 /sfa 站点最近的启动日志。")
    except (OSError, ValueError, http.client.HTTPException) as exc:
        sys.exit(f"订阅站点错误：{exc}")
