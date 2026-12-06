#!/bin/bash
# v1.7.8：最小特权代理。仅由包用户通过 sudo -n 调用。
# install_callback 在 /etc/sudoers.d/fncleankernel 中只放行本脚本路径。
# 脚本内部校验参数：只允许 --engine + 固定的引擎 action（--clean / --fix-cron-mail）。
set -u

ACTION="${1:-}"
shift || true

ENGINE_DIR="$(cd "$(dirname "$0")" && pwd)"
ENGINE="$ENGINE_DIR/kernel_clean.py"
VAR="${TRIM_PKGVAR:-/vol1/@appdata/fncleankernel}"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$VAR/log/priv.log" 2>/dev/null || true; }

case "$ACTION" in
    --engine)
        # $1 是引擎 action，只放行这两个写操作；只读操作不需要 root
        case "${1:-}" in
            --clean|--fix-cron-mail) ;;
            *) echo "refused engine action: ${1:-}(none)" >&2; exit 2 ;;
        esac
        EACTION="$1"
        shift
        # 其余参数只允许 --items=<小写字母/下划线/逗号/连字符>，防注入。
        # --items 必须完整透传，否则引擎按空列表处理（v1.7.8 实测踩坑）。
        for a in "$@"; do
            case "$a" in
                --items=[a-z_,\-]*) ;;
                *) echo "refused engine arg: $a" >&2; exit 2 ;;
            esac
        done
        [ -f "$ENGINE" ] || { echo "engine missing: $ENGINE" >&2; exit 3; }
        # 保留 LANG，避免 env_reset 让 grub-mkconfig 少生成 locale/gettext 行
        lang="${LANG:-en_US.UTF-8}"
        log "engine $EACTION $* (LANG=$lang, uid=$(id -u))"
        exec env LANG="$lang" TRIM_APPDEST="${TRIM_APPDEST:-/vol1/@appcenter/fncleankernel}" \
             TRIM_PKGVAR="$VAR" \
             /usr/bin/python3 "$ENGINE" "$EACTION" "$@"
        ;;

    *)
        echo "refused action: $ACTION" >&2
        exit 2
        ;;
esac
