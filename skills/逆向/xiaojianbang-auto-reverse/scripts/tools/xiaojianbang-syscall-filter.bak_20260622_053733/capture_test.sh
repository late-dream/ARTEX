#!/bin/bash
# 单 App 测试：冷启动一个目标 App，抓内核 dmesg 里的 [scfilter] 日志
# 作者：小肩膀   微信：xiaojianbang8888
#
# 用法:
#   ./capture_test.sh <package> <uid> [tag] [采集秒数]
#   ./capture_test.sh com.example.target 10239 target 20
#
# 会同时保存「命中」和「全量 DUMP」两份日志（需先 ./load.sh ctl 'dump=on'）
set -e
ADB="${XJB_ADB:-${ADB:-adb}}"
DIR="$(dirname "$0")"
OUT="$DIR/logs"
mkdir -p "$OUT"
dev() { $ADB shell su -c "$*"; }

if [ -z "$1" ] || [ -z "$2" ]; then
  echo "用法: $0 <package> <uid> [tag] [采集秒数]"
  exit 1
fi
PKG="$1"
APPUID="$2"
TAG="${3:-$(echo "$PKG" | tr '.:' '__')}"
WAIT="${4:-12}"

echo "目标: $PKG (uid $APPUID), 采集 ${WAIT}s"
# 关闭所有App，只启目标，保证日志干净
dev "am force-stop $PKG"
sleep 1
# 清内核环形缓冲，避免历史日志和 dmesg 时间戳格式影响本轮结果
dev "dmesg -C" 2>/dev/null || true
echo "冷启动 ..."
dev "monkey -p $PKG -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1"
sleep "$WAIT"

dev "dmesg 2>/dev/null | grep '\[scfilter\]'" > "$OUT/${TAG}_raw.log" || true

# 命中（含 FAKE 行）
grep -E "uid:$APPUID([^0-9]|$)" "$OUT/${TAG}_raw.log" | grep -v ' DUMP ' > "$OUT/${TAG}_hits.log" || true
# 全量（保留 syscall名 + [分类/关键词] 或 DUMP 标签，去时间戳和FAKE行后整行去重）
grep -E "uid:$APPUID([^0-9]|$)" "$OUT/${TAG}_raw.log" \
  | grep -v ' -> FAKE ' \
  | sed -E 's/^\[[0-9.]+\] //' \
  | sort -u > "$OUT/${TAG}_allpaths.log" || true

if grep -q 'lrsym:' "$OUT/${TAG}_hits.log" 2>/dev/null; then
  "$DIR/resolve.py" --kresolve "$OUT/${TAG}_hits.log" > "$OUT/${TAG}_resolved.log"
  "$DIR/resolve.py" --kresolve "$OUT/${TAG}_allpaths.log" > "$OUT/${TAG}_allpaths_resolved.log"
fi

echo "----"
echo "原始:            $OUT/${TAG}_raw.log       ($(wc -l < "$OUT/${TAG}_raw.log") 行)"
echo "命中(含FAKE):    $OUT/${TAG}_hits.log      ($(wc -l < "$OUT/${TAG}_hits.log") 行)"
echo "全量去重路径:    $OUT/${TAG}_allpaths.log  ($(wc -l < "$OUT/${TAG}_allpaths.log") 行)"
[ -f "$OUT/${TAG}_resolved.log" ] && echo "命中解析:        $OUT/${TAG}_resolved.log"
echo ""
echo "命中分类统计:"
grep -oE '\[(ROOT|FRIDA|XPOSED|AOSP)/' "$OUT/${TAG}_hits.log" 2>/dev/null | sort | uniq -c || echo "  (无)"
echo "退出/信号事件:"
grep -oE '\[(EXIT|SIGNAL)/[^]]+\]' "$OUT/${TAG}_hits.log" 2>/dev/null | sort | uniq -c || echo "  (无)"
