#!/usr/bin/env sh
# 提交前拦截 docs/images 下的超大图片（默认 5 MiB）。
# 为什么需要：.gitignore 只能按文件名放行图片，管不了体积；图片一旦进入 git 历史，之后很难真正清理。
# 调用方：web/.husky/pre-commit。也可手动运行：sh scripts/check-docs-images.sh
# 调整上限：ARTEX_MAX_IMAGE_MB=8；临时跳过（谨慎）：ARTEX_SKIP_IMAGE_SIZE_CHECK=1
set -u

if [ "${ARTEX_SKIP_IMAGE_SIZE_CHECK:-0}" = "1" ]; then
  echo "[docs-images] ARTEX_SKIP_IMAGE_SIZE_CHECK=1，跳过图片体积检查"
  exit 0
fi

max_mb=${ARTEX_MAX_IMAGE_MB:-5}
case "$max_mb" in
  '' | *[!0-9]*)
    echo "[docs-images] ARTEX_MAX_IMAGE_MB 必须是正整数（当前：'$max_mb'）" >&2
    exit 1
    ;;
esac
max_bytes=$((max_mb * 1024 * 1024))

root=$(git rev-parse --show-toplevel 2>/dev/null) || {
  echo "[docs-images] 不在 git 仓库内，跳过检查"
  exit 0
}
cd "$root" || exit 1

# 只看本次提交新增/修改的图片；删除与重命名不占新体积（重命名沿用旧对象）
staged=$(git diff --cached --name-only --diff-filter=ACM -- docs/images)
[ -n "$staged" ] || exit 0

bad=0
old_ifs=$IFS
IFS='
'
for f in $staged; do
  case "$f" in
    *.png | *.gif | *.jpg | *.jpeg | *.webp | *.svg) ;;
    *) continue ;;
  esac
  # 已从工作区删除但仍在索引里的文件不检查体积
  [ -f "$f" ] || continue
  size=$(wc -c <"$f" | tr -d ' ')
  if [ "${size:-0}" -gt "$max_bytes" ]; then
    whole=$((size / 1048576))
    frac=$(((size % 1048576) * 10 / 1048576))
    echo "[docs-images] 图片超过 ${max_mb} MiB：$f（${whole}.${frac} MiB）" >&2
    bad=1
  fi
done
IFS=$old_ifs

if [ "$bad" -ne 0 ]; then
  echo "[docs-images] 请先压缩/裁剪后再提交；确需临时放行：ARTEX_SKIP_IMAGE_SIZE_CHECK=1 git commit ..." >&2
  exit 1
fi
exit 0
