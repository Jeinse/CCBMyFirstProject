#!/usr/bin/env python3
"""为已安装的 hy2-realm.py 生成 sing-box Android 远程配置。

把这个文件放在 ~/app/sfa_sub.py。添加独立的 Python WSGI 站点
jingbu.alwaysdata.net/sfa，应用文件为 app/sfa_sub.py，关闭 HTTP 缓存。
在另一 SSH 窗口执行 python3 ~/app/sfa_sub.py。无需重启 HY2。
--rotate 更换订阅密码，--disable 停用订阅。已下载的节点凭据仍然有效。
"""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile

APP = Path(__file__).resolve().parent
WORK = APP / "hy2-realm"
STATE = WORK / "sfa-private"
PROFILE = STATE / "profile.json"
SECRET = STATE / "access.txt"
HOST = "jingbu.alwaysdata.net"
PATH = "/sfa/profile.json"
USER = "sfa"


def make_profile():
    node = json.loads((WORK / "client-outbound.json").read_text(encoding="utf-8"))
    if (node.get("type") != "hysteria2" or not node.get("realm", {}).get("realm_id")
            or not node.get("password") or not node.get("tls", {}).get("enabled")
            or not node["tls"].get("certificate_public_key_sha256")
            or node["tls"].get("insecure") or "key_path" in node["tls"] or "key" in node["tls"]):
        raise ValueError("请使用上一版脚本生成的、已固定证书公钥的 HY2 Realm 出站文件。")
    node["tag"] = "hy2-realm"
    node["domain_resolver"] = "bootstrap"
    # 引导解析在隧道外完成，普通应用的 DNS 使用经过节点的 DoH。
    return {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {"type": "local", "tag": "bootstrap"},
                {"type": "https", "tag": "remote-dns", "server": "1.1.1.1",
                 "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                 "detour": "hy2-realm"},
            ],
            "final": "remote-dns", "strategy": "prefer_ipv4",
        },
        "inbounds": [{
            "type": "tun", "tag": "tun-in", "auto_route": True, "mtu": 1400,
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        }],
        "outbounds": [node, {"type": "direct", "tag": "direct"}],
        "route": {
            "default_domain_resolver": "bootstrap",
            "auto_detect_interface": True,
            "rules": [
                {"port": 53, "action": "hijack-dns"},
                {"ip_is_private": True, "action": "route", "outbound": "direct"},
            ],
            "final": "hy2-realm",
        },
    }


def atomic_write(path, data):
    fd, tmp = tempfile.mkstemp(dir=STATE)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def password():
    value = SECRET.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{48}", value):
        raise ValueError("订阅密码文件异常，可加 --rotate 重新生成。")
    return value


def auth(pw):
    return "Basic " + base64.b64encode((USER + ":" + pw).encode("ascii")).decode("ascii")


def challenge(pw):
    # 确认访问的是同一个部署，避免向错误的站点发送认证信息。
    marker = hashlib.sha256(("sfa-sub-" + pw).encode("ascii")).hexdigest()[:24]
    return 'Basic realm="SFA-' + marker + '"'


def application(environ, start_response):
    def respond(status, body=b"", headers=()):
        start_response(status, [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Cache-Control", "private, no-store, max-age=0"),
            ("Vary", "Authorization"), ("X-Content-Type-Options", "nosniff"),
            ("X-Robots-Tag", "noindex, nofollow"), ("Content-Length", str(len(body))),
        ] + list(headers))
        return [b"" if environ.get("REQUEST_METHOD") == "HEAD" else body]

    proto = environ.get("HTTP_X_FORWARDED_PROTO") or environ.get("wsgi.url_scheme", "")
    if (proto.lower() != "https" or environ.get("REQUEST_METHOD") not in ("GET", "HEAD")
            or environ.get("PATH_INFO") not in (PATH, "/profile.json")
            or environ.get("HTTP_HOST", "").lower() not in (HOST, HOST + ":443")):
        return respond("404 Not Found")
    try:
        pw = password()
    except (OSError, ValueError):
        return respond("404 Not Found")
    received = environ.get("HTTP_AUTHORIZATION", "").encode("latin-1", "replace")
    if not hmac.compare_digest(received, auth(pw).encode("ascii")):
        return respond("401 Unauthorized", headers=[("WWW-Authenticate", challenge(pw))])
    try:
        body = PROFILE.read_bytes()
    except OSError:
        return respond("503 Service Unavailable")
    return respond("200 OK", body)


def fetch(pw=None):
    # 只请求指定 HTTPS 主机，不跟随重定向，不经过第三方转换服务。
    conn = http.client.HTTPSConnection(HOST, timeout=12, context=ssl.create_default_context())
    try:
        headers = {"Cache-Control": "no-cache", "Accept-Encoding": "identity"}
        if pw:
            headers["Authorization"] = auth(pw)
        conn.request("GET", PATH, headers=headers)
        r = conn.getresponse()
        return r.status, r.getheader("WWW-Authenticate"), r.read(256 * 1024)
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="校验并生成 SFA 远程配置地址")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--rotate", action="store_true", help="更换订阅密码，旧链接失效")
    group.add_argument("--disable", action="store_true", help="停止提供订阅，保留本地配置")
    args = parser.parse_args()
    os.umask(0o077)
    if WORK.is_symlink() or STATE.is_symlink() or not WORK.is_dir():
        raise SystemExit("请将此文件放在现有 sing-box 旁边，确认同级目录有 hy2-realm。")
    if args.disable:
        if SECRET.exists():
            SECRET.unlink()
        print("已停用订阅。已导入的节点凭据仍有效。")
        return
    profile = (json.dumps(make_profile(), indent=2, ensure_ascii=False) + "\n").encode()
    subprocess.run([str(APP / "sing-box"), "check", "-c", "stdin"],
                   input=profile, cwd=WORK, check=True)
    STATE.mkdir(mode=0o700, exist_ok=True)
    STATE.chmod(0o700)
    if SECRET.is_symlink() or PROFILE.is_symlink():
        raise SystemExit("订阅文件路径异常，已停止。")
    if args.rotate or not SECRET.exists():
        atomic_write(SECRET, secrets.token_hex(24).encode("ascii"))
    pw = password()
    atomic_write(PROFILE, profile)
    print("配置已通过本机 sing-box 检查。可离线导入的文件保存在", PROFILE)
    print("正在核对 HTTPS 访问权限……", flush=True)
    status, prompt, _ = fetch()
    if status != 401 or prompt != challenge(pw):
        raise SystemExit(f"未验证订阅站点（匿名 HTTP {status}）。请核对 WSGI 站点地址、文件路径和缓存设置，生效后再运行。没有发送密码。")
    status, _, received = fetch(pw)
    if status != 200 or not hmac.compare_digest(received, profile):
        raise SystemExit(f"受保护的配置与本机不一致（HTTP {status}）。请关闭站点缓存并检查认证头转发。")
    print("订阅已验证。仅将下一行复制到自己的 SFA 远程配置，不要分享或截图。")
    print(f"https://{USER}:{pw}@{HOST}{PATH}")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError:
        sys.exit("sing-box 检查未通过，未更新订阅。")
    except (OSError, ValueError, http.client.HTTPException) as error:
        sys.exit(f"无法完成订阅检查：{error}")
