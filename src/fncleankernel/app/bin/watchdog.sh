#!/bin/bash
# fncleankernel 状态自愈守护
# 由 systemd timer 每 5 分钟调用一次（oneshot），检测 Web unix socket 是否存在，
# 发现"应用中心显示 running 但 socket 没了"的假死状态时自动 restart。
#
# 安全边界：
#   - 只拉起本应用自己的 Web 服务（与 cmd/main start 等价），不碰系统服务/防火墙
#   - v1.7.8：以包用户身份启动 Web（runuser），绝不留下 root Web 进程
#   - 有显式禁用开关：appdata/watchdog.disabled 文件存在即跳过
#   - 每次动作写 appdata/log/watchdog.log，可审计
#   - socket 在就静默退出（幂等，可被反复调用）

set +e
APP="${TRIM_APPDEST:-/vol1/@appcenter/fncleankernel}"
VAR="${TRIM_PKGVAR:-/vol1/@appdata/fncleankernel}"
SOCKET="$APP/app.sock"
LOG="$VAR/log/watchdog.log"
PKGUSER="${TRIM_USERNAME:-fncleankernel}"

mkdir -p "$VAR/log" "$VAR/run" 2>/dev/null

# 显式禁用开关
if [ -f "$VAR/watchdog.disabled" ]; then
    exit 0
fi

ts () { date '+%Y-%m-%d %H:%M:%S'; }

sock_ok () {
    [ -S "$SOCKET" ]
}

# socket 在 → 健康，静默退出
if sock_ok; then
    exit 0
fi

# socket 不在 → 记录并尝试自愈
echo "[$(ts)] socket $SOCKET missing, self-heal triggered" >> "$LOG" 2>&1

# 保留现场
ps aux | grep -F "$APP/web/server.py" | grep -v grep >> "$LOG" 2>&1

# 拉起 Web 服务：以包用户身份（与 cmd/main 一致），不产生 root Web 进程
PID="$VAR/run/web.pid"
PY="${KC_PYTHON:-/usr/bin/python3}"
START_CMD="env GATEWAY_PREFIX=/app/fncleankernel SOCKET_PATH=$SOCKET TRIM_APPDEST=$APP TRIM_PKGVAR=$VAR $PY $APP/web/server.py"

if [ -f "$PID" ] && kill -0 "$(cat "$PID" 2>/dev/null)" 2>/dev/null; then
    echo "[$(ts)] stale PID exists but socket down, killing old process" >> "$LOG" 2>&1
    kill "$(cat "$PID")" 2>/dev/null
    sleep 1
fi
rm -f "$PID" "$SOCKET"

if command -v runuser >/dev/null 2>&1 && id "$PKGUSER" >/dev/null 2>&1; then
    nohup runuser -u "$PKGUSER" -- bash -c "$START_CMD" >> "$VAR/log/web.log" 2>&1 &
else
    echo "[$(ts)] WARN: runuser/$PKGUSER unavailable, starting as current user" >> "$LOG" 2>&1
    nohup bash -c "$START_CMD" >> "$VAR/log/web.log" 2>&1 &
fi
echo $! > "$PID"

# 验证自愈结果
sleep 2
if sock_ok; then
    echo "[$(ts)] self-heal OK: socket $SOCKET ready" >> "$LOG" 2>&1
    exit 0
else
    echo "[$(ts)] self-heal FAILED: socket $SOCKET still missing (check $VAR/log/web.log)" >> "$LOG" 2>&1
    exit 2
fi
