#!/bin/bash
# xiaojianbang-syscall-filter KPM 加载/控制脚本（在 PC 上通过 adb 操作设备）
#
# 作者：小肩膀   微信：xiaojianbang8888
#
# 用法:
#   ./load.sh load            加载模块
#   ./load.sh unload          卸载模块
#   ./load.sh status          查看运行状态
#   ./load.sh list            列出已加载模块
#   ./load.sh ctl 'AOSP=off'  运行时控制（参数必须无空格）
#   ./load.sh reload          重新推送并加载（改完代码后用）
#
# 控制命令(单 token，无空格):
#   trace=on|off  fake=on|off  dump=on|off  exitmon=on|off
#   ROOT=on|off  FRIDA=on|off  XPOSED=on|off  AOSP=on|off
#   uidadd=10299  uiddel=10299  uidclear  status
#
# superkey:
#   默认使用 xiaojianbang8888；可用环境变量 XJB_KP_SUPERKEY 覆盖。
#   默认验证失败时（push 分支除外）会交互询问 superkey。

set -e
ADB="${XJB_ADB:-${ADB:-adb}}"
KP="/data/local/tmp/kpatch"
SK="${XJB_KP_SUPERKEY:-xiaojianbang8888}"
KPM_LOCAL="$(dirname "$0")/syscallhook.kpm"
KPM_DEV=/data/local/tmp/scfilter.kpm
NAME=xiaojianbang-syscall-filter

dev() { $ADB shell su -c "$*"; }

# 用只读的 kpm list 探测 superkey 是否有效。
# superkey 错误时 kpatch 通常返回非零，或输出含错误关键词。
# 注意：关键词列表是按常见情况推测的，真机第一次运行后可能需要按实际输出调整。
sk_ok() {
  local out rc
  set +e
  out="$($ADB shell su -c "$KP $1 kpm list" 2>&1)"
  rc=$?
  set -e
  [ "$rc" -eq 0 ] || return 1
  if echo "$out" | grep -qiE 'superkey|invalid|denied|no permission|not allowed|error'; then
    return 1
  fi
  return 0
}

# 先用默认/环境变量 superkey；失败则交互询问（最多 3 次）。
ensure_sk() {
  if sk_ok "$SK"; then
    return 0
  fi
  echo "默认 superkey 验证失败（$SK）。" >&2
  if [ ! -e /dev/tty ]; then
    echo "无交互终端，无法询问 superkey；请用 XJB_KP_SUPERKEY 指定后重试。" >&2
    exit 1
  fi
  local i
  for i in 1 2 3; do
    printf '请输入设备 KernelPatch superkey: ' >&2
    read -r SK </dev/tty || { echo "读取失败。" >&2; exit 1; }
    if sk_ok "$SK"; then
      echo "superkey 验证通过。" >&2
      return 0
    fi
    echo "superkey 仍无效，请重试。" >&2
  done
  echo "superkey 多次验证失败，退出。" >&2
  exit 1
}

# push 分支只用 adb push，不接触 superkey，无需探测。
case "$1" in
  push) ;;
  *) ensure_sk ;;
esac

case "$1" in
  load)
    dev "$KP $SK kpm load $KPM_DEV"
    ;;
  unload)
    dev "$KP $SK kpm unload $NAME"
    ;;
  status)
    dev "$KP $SK kpm ctl0 $NAME status >/dev/null"
    dev "dmesg | grep -E '\[scfilter\] status(_cat|_uid)?:' | tail -4"
    echo
    ;;
  list)
    dev "$KP $SK kpm list"
    echo
    ;;
  info)
    dev "$KP $SK kpm info $NAME"
    ;;
  ctl)
    dev "$KP $SK kpm ctl0 $NAME '$2' >/dev/null"
    dev "dmesg | grep -E '\[scfilter\] status(_cat|_uid)?:' | tail -4"
    echo
    ;;
  push)
    $ADB push "$KPM_LOCAL" "$KPM_DEV"
    echo "pushed"
    ;;
  reload)
    $ADB push "$KPM_LOCAL" "$KPM_DEV"
    dev "$KP $SK kpm unload $NAME 2>/dev/null; $KP $SK kpm load $KPM_DEV"
    ;;
  *)
    echo "用法: $0 {load|unload|status|list|info|push|reload|ctl '<cmd>'}"
    exit 1
    ;;
esac
