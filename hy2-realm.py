#!/usr/bin/env python3
"""在当前 SSH 会话中试运行 sing-box 1.14.x 的 Hysteria2 Realm。

运行 python3 ~/app/hy2-realm.py，按 Ctrl+C 停止。
加 --check 只准备凭据和校验配置，不启动节点。
所有文件只写入 ~/app/hy2-realm/，不会修改站点配置或安装后台服务。
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

APP = Path.home() / "app"
SB = APP / "sing-box"
WORK = APP / "hy2-realm"
SNI = "hy2.test"
FILES = ("server.json", "server.key", "server.crt", "client-outbound.json")
STUN = ["stun.voipgate.com:3478", "stun.nextcloud.com:3478",
        "global.stun.twilio.com:3478"]


def write_json(file, obj):
    with file.open("x", encoding="utf-8") as stream:
        json.dump(obj, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def prepare():
    # 先在同级目录生成整套文件，避免中途失败后留下不配对的密钥和配置。
    tmp = Path(tempfile.mkdtemp(prefix="hy2-init-", dir=APP))
    try:
        subprocess.run([
            "openssl", "req", "-new", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-sha256", "-days", "365", "-subj", "/CN=" + SNI,
            "-addext", "subjectAltName=DNS:" + SNI,
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=serverAuth",
            "-keyout", "server.key", "-out", "server.crt",
        ], cwd=tmp, check=True)
        der = subprocess.check_output([
            "openssl", "pkey", "-in", "server.key", "-pubout", "-outform", "DER"
        ], cwd=tmp)
        pin = base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")
        password = secrets.token_hex(24)
        realm = {
            "server_url": "https://realm.hy2.io",
            "token": "public",
            "realm_id": secrets.token_hex(16),
            "ip_version": 4,
            "stun_servers": STUN,
        }
        server = {
            "log": {"level": "info"},
            "dns": {"servers": [{"type": "local", "tag": "local-dns"}]},
            "inbounds": [{
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "0.0.0.0",
                "listen_port": 0,
                "users": [{"name": "owner", "password": password}],
                "tls": {
                    "enabled": True,
                    "certificate_path": str(WORK / "server.crt"),
                    "key_path": str(WORK / "server.key"),
                },
                "realm": realm,
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "default_domain_resolver": "local-dns",
                "rules": [
                    {"action": "resolve", "strategy": "prefer_ipv4"},
                    {"ip_is_private": True, "action": "reject"},
                ],
                "final": "direct",
            },
        }
        # 客户端出站片段只包含公钥指纹，不需要复制服务器私钥。
        client = {
            "type": "hysteria2",
            "tag": "hy2-realm",
            "password": password,
            "realm": realm,
            "tls": {
                "enabled": True,
                "server_name": SNI,
                "certificate_public_key_sha256": [pin],
            },
        }
        write_json(tmp / "server.json", server)
        write_json(tmp / "client-outbound.json", client)
        for name in FILES:
            (tmp / name).chmod(0o600)
        if WORK.exists() or WORK.is_symlink():
            raise SystemExit("目标目录已存在，已停止以保护原有文件。")
        tmp.rename(WORK)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def main():
    parser = argparse.ArgumentParser(description="HY2 Realm 前台试运行")
    parser.add_argument("--check", action="store_true", help="仅生成并校验服务端配置")
    flags = parser.parse_args()
    os.umask(0o077)
    if not SB.is_file() or not os.access(SB, os.X_OK):
        raise SystemExit(f"请先确认 {SB} 存在且可执行。")
    if WORK.is_symlink():
        raise SystemExit("配置目录是符号链接，已停止。")
    if not WORK.exists():
        prepare()
        print("已生成独立的凭据和配置。")
    else:
        print("正在复用现有凭据和配置。")
    if not WORK.is_dir() or WORK.stat().st_uid != os.getuid():
        raise SystemExit(f"请检查 {WORK} 的归属和类型。")
    WORK.chmod(0o700)
    for name in FILES:
        file = WORK / name
        if file.is_symlink() or not file.is_file() or file.stat().st_uid != os.getuid():
            raise SystemExit(f"文件缺失或归属异常：{file}。未重新生成凭据。")
        file.chmod(0o600)
    os.chdir(WORK)
    lock = os.open("run.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("当前已有进程使用这套配置，请勿重复启动。")
    subprocess.run(["openssl", "x509", "-in", "server.crt", "-checkend", "0",
                    "-noout"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([SB, "check", "-c", "server.json"], check=True)
    print("服务端配置检查通过。客户端出站片段保存在", WORK / "client-outbound.json")
    print("请保护密码、Realm ID、私钥和日志中的 session 值。")
    if flags.check:
        print("仅检查配置，未启动节点。")
        return
    print("正以前台模式启动。等待 Realm 注册日志，按 Ctrl+C 停止。", flush=True)
    os.set_inheritable(lock, True)
    os.execv(SB, [str(SB), "run", "-c", "server.json"])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except subprocess.CalledProcessError as exc:
        sys.exit(f"{Path(exc.cmd[0]).name} 检查或执行失败，退出码 {exc.returncode}。未启动节点。")
    except OSError as exc:
        sys.exit(f"执行失败：{exc}")
