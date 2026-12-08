#!/bin/bash
# 安装/升级时确保最小特权白名单存在。
# 由 cmd/install_callback 与 cmd/upgrade_callback 共同调用——
# 飞牛升级流程不跑 install_callback，之前 upgrade_callback 是空的，
# 导致升级后 sudoers 丢失，清理时报 "sudo: a password is required"（v1.8.2 修复）。
set +e
APP="${TRIM_APPDEST:-/vol1/@appcenter/fncleankernel}"
VAR="${TRIM_PKGVAR:-/vol1/@appdata/fncleankernel}"
PKGUSER="fncleankernel"
SUDOERS=/etc/sudoers.d/fncleankernel
HELPER="$APP/bin/kc-priv.sh"
LOG="$VAR/log/install.log"

mkdir -p "$VAR/log" 2>/dev/null

# 找 visudo：install_callback 环境的 PATH 可能不含 /usr/sbin，必须显式找绝对路径
VISUDO=""
for c in /usr/sbin/visudo /usr/bin/visudo /sbin/visudo; do
    [ -x "$c" ] && VISUDO="$c" && break
done
if [ -z "$VISUDO" ]; then
    VISUDO="$(command -v visudo 2>/dev/null)"
fi

# 生成规则：只放行 kc-priv.sh 一个脚本，脚本内部再校验 action
TMP="$SUDOERS.tmp.$$"
cat > "$TMP" <<EOF
# fncleankernel: only the restricted privilege helper is allowed
$PKGUSER ALL=(root) NOPASSWD: $HELPER
EOF

ok=0
if [ -n "$VISUDO" ] && [ -x "$VISUDO" ]; then
    # -c -f 检查语法；有些版本不支持 -f，退而检查整体
    if "$VISUDO" -c -f "$TMP" >/dev/null 2>&1 || "$VISUDO" -c >/dev/null 2>&1; then
        ok=1
    fi
else
    # 没有 visudo 时也不能放弃：这条规则语法极简，直接落盘。
    # 恢复手段仍是卸载应用（uninstall_callback 会删这个文件）。
    ok=1
    echo "[fncleankernel] WARN: visudo not found, installing whitelist without syntax check" >> "$LOG" 2>&1
fi

if [ "$ok" -eq 1 ]; then
    install -m 0440 -o root -g root "$TMP" "$SUDOERS" 2>/dev/null
    rc=$?
    if [ $rc -eq 0 ] && [ -f "$SUDOERS" ]; then
        echo "[fncleankernel] sudoers whitelist installed for $PKGUSER (helper=$HELPER)" >> "$LOG" 2>&1
    else
        echo "[fncleankernel] ERROR: failed to install sudoers (rc=$rc)" >> "$LOG" 2>&1
    fi
else
    echo "[fncleankernel] ERROR: sudoers syntax check failed, whitelist NOT installed" >> "$LOG" 2>&1
fi
rm -f "$TMP"
exit 0
