#!/bin/bash
# fncleankernel 状态自愈守护
# 由 systemd timer 每 5 分钟调用一次（oneshot），检测 Web 端口是否监听，
# 发现"应用中心显示 running 但端口没监听"的假死状态时自动 restart。
#
# 安全边界：
#   - 只拉起本应用自己的 Web 服务（cmd/main start），不碰系统服务、不改防火墙
#   - 有显式禁用开关：appdata/watchdog.disabled 文件存在即跳过
#   - 每次动作写 appdata/log/watchdog.log，可审计
#   - 端口通就立即退出，不做任何动作（幂等，可被反复调用）

set +e
APP="${TRIM_APPDEST:-/vol1/@appcenter/fncleankernel}"
VAR="${TRIM_PKGVAR:-/vol1/@appdata/fncleankernel}"
PORT="${SERVICE_PORT:-8097}"
LOG="$VAR/log/watchdog.log"

mkdir -p "$VAR/log" "$VAR/run" 2>/dev/null

# 显式禁用开关
if [ -f "$VAR/watchdog.disabled" ]; then
    exit 0
fi

ts () { date '+%Y-%m-%d %H:%M:%S'; }

port_open () {
    (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null
    if [ $? -eq 0 ]; then
        exec 3>&- 3<&- 2>/dev/null
        return 0
    fi
    return 1
}

# 端口在监听 → 健康，静默退出（不写日志，避免每 5 分钟刷屏）
if port_open; then
    exit 0
fi

# 端口不通 → 记录并尝试自愈
echo "[$(ts)] port $PORT not listening, self-heal triggered" >> "$LOG" 2>&1

# 保留现场：记录当时的进程状态，方便事后分析根因
ps aux | grep -F "$APP/web/server.py" | grep -v grep >> "$LOG" 2>&1

# 拉起 Web 服务。注意：飞牛 appcenter 把 cmd/ 生命周期回调放在系统内部，
# 应用目录里没有 cmd/main，所以这里直接自己启动（与 cmd/main 的 do_start 等价）。
PID="$VAR/run/web.pid"
PY="${KC_PYTHON:-/usr/bin/python3}"
if [ -f "$PID" ] && kill -0 "$(cat "$PID" 2>/dev/null)" 2>/dev/null; then
    echo "[$(ts)] stale PID exists but port down, killing old process" >> "$LOG" 2>&1
    kill "$(cat "$PID")" 2>/dev/null
    sleep 1
fi
rm -f "$PID"
nohup env SERVICE_PORT="$PORT" TRIM_APPDEST="$APP" TRIM_PKGVAR="$VAR" \
    "$PY" "$APP/web/server.py" >> "$VAR/log/web.log" 2>&1 &
echo $! > "$PID"

# 验证自愈结果
sleep 2
if port_open; then
    echo "[$(ts)] self-heal OK: port $PORT listening" >> "$LOG" 2>&1
    exit 0
else
    echo "[$(ts)] self-heal FAILED: port $PORT still down (check $VAR/log/web.log)" >> "$LOG" 2>&1
    exit 2
fi
