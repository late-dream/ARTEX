#!/bin/sh
# Cordon 容器 egress 收口：把「Bash/脚本原始 socket 绕过记录代理」从残余风险
# 降为已覆盖（docs/safety.md R1 + §3.3 的最小版实现）。
#
# 原理：在宿主机 filter/FORWARD 上按容器 IP 做默认拒绝，只放行
#   1) 已建立连接的回包；2) 同一 lab 编排网络内的靶场/数据库；3) 显式声明的
#   目的地（如 LLM API 的 IP:443）。其余出站一律记录后拒绝。
# 这样即使 agent 用 nc/python socket/curl --noproxy 直连，也连不出去；唯一
# 允许的「任意目标」出口是记录代理（代理进程本身在宿主机/同容器内，其上游
# 连接由本规则之外的流量强制？见下）。
#
# 重要限制（必须读）：
#   - 记录代理与 artex 通常在同一容器里，所以本规则**不能**只放行代理端口；
#     它按「目标 IP」放行，代理真正要访问的靶场在 lab 网段内（已放行），
#     外网目标在 lab/authorized 模式下本来就会被 scope 拒绝。本层解决的是
#     「绕过代理直连任意公网」，而不是替代 scope 判定。
#   - 需要 Linux 宿主机 root + iptables；Docker Desktop（Windows/macOS）的
#     流量不经过宿主机 FORWARD，本脚本不适用，请用 Linux 主机/VM 跑 lab。
#   - 规则只影响指定容器，不影响宿主机 SSH/其他容器；删除用 remove 子命令
#     （按注释里的**精确**容器标签删除，不会误删前缀相同的其它容器）。
#   - 使用前先用 --dry-run 检查规则，再 apply。
#
# 用法：
#   sudo sh deploy/lab/egress-firewall.sh apply  --container artex-lab-artex-1 \
#        --allow-lab-subnet 172.18.0.0/16 \
#        --allow-dest 203.0.113.10:443 --allow-dest 198.51.100.7:443
#   sudo sh deploy/lab/egress-firewall.sh remove --container artex-lab-artex-1
#   sh deploy/lab/egress-firewall.sh check --container artex-lab-artex-1
#   # 无 docker/无 root 的自检（打印将执行的规则）：
#   sh deploy/lab/egress-firewall.sh apply --container-ip 172.18.0.5 \
#        --allow-lab-subnet 172.18.0.0/16 --allow-dest 203.0.113.10:443 --dry-run
#
# 说明：--allow-dest 只接受 IPv4/CIDR，可带 :port（默认 = 该 IP 的所有 TCP 端口，
# 建议总是带端口）。域名请在 apply 前自行用 getent/dig 解析成 IP；IP 轮换的
# LLM/CDN 端点建议走受控出口代理，而不是反复改防火墙。

set -eu

IPT="${IPTABLES:-iptables}"
CHAIN="${ARTEX_EGRESS_CHAIN:-ARTEX_EGRESS}"
TAG_PREFIX="artex-egress:"
DRY_RUN=0

usage() {
  # 只打印文件头注释：到 set -eu 之前为止，避免把代码行带进 --help 输出。
  sed -n '2,/^set -eu/{ /^set -eu/d; s/^# \{0,1\}//; p; }' "$0"
  exit "${1:-0}"
}

die() {
  echo "artex-egress: $*" >&2
  exit 1
}

# run 是唯一执行 iptables 的入口：dry-run 只打印，便于在无 root/无 iptables
# 的开发机上核对规则内容。
run() {
  if [ "$DRY_RUN" = 1 ]; then
    printf '+ %s %s\n' "$IPT" "$*"
    return 0
  fi
  "$IPT" "$@"
}

# quote 只为 dry-run 展示保留双引号（-m comment --comment 的值含冒号）。
q() { printf '"%s"' "$1"; }

container="" container_ip="" allow_lab="" allow_dests="" dry=0
cmd="${1:-}"
[ -n "$cmd" ] || usage 1
shift

while [ $# -gt 0 ]; do
  case "$1" in
    --container) container="${2:?--container 需要值}"; shift 2 ;;
    --container-ip) container_ip="${2:?--container-ip 需要值}"; shift 2 ;;
    --allow-lab-subnet) allow_lab="$allow_lab ${2:?--allow-lab-subnet 需要值}"; shift 2 ;;
    --allow-dest) allow_dests="$allow_dests ${2:?--allow-dest 需要值}"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "未知参数: $1（--help 查看用法）" ;;
  esac
done
DRY_RUN=$dry

case "$cmd" in
  apply|remove|check) ;;
  *) usage 1 ;;
esac

if [ "$cmd" = apply ]; then
  [ -n "$container" ] || [ -n "$container_ip" ] || die "apply 需要 --container 或 --container-ip"
  if [ -z "$container" ] && [ "$DRY_RUN" != 1 ]; then
    die "apply 需要 --container（--container-ip 仅用于 --dry-run 自检：无法按容器清理旧规则）"
  fi
else
  [ -n "$container" ] || [ -n "$container_ip" ] || die "$cmd 需要 --container 或 --container-ip"
fi
if [ -n "$container" ]; then
  case "$container" in
    *[!A-Za-z0-9_.-]*) die "容器名只能包含字母/数字/_./-: $container" ;;
  esac
fi

if [ "$DRY_RUN" != 1 ] && [ "$(id -u)" != 0 ]; then
  die "需要 root（或在支持 iptables 的 Linux 主机上使用），可先用 --dry-run 检查规则"
fi
if [ "$DRY_RUN" != 1 ]; then
  command -v "$IPT" >/dev/null 2>&1 || die "找不到 $IPT（Linux iptables）"
fi

container_ips() {
  if [ -n "$container_ip" ]; then
    printf '%s\n' "$container_ip"
    return
  fi
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$container" \
    | tr ' ' '\n' | grep -v '^$'
}

container_networks() {
  docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' "$container" \
    | tr ' ' '\n' | grep -v '^$'
}

# auto_lab_subnets 从容器所在 docker network 的 IPAM 配置推导网段，避免手工抄错。
auto_lab_subnets() {
  [ -n "$container" ] || return 0
  for net in $(container_networks); do
    docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$net" 2>/dev/null || true
  done
}

# 只允许 IPv4/IPv6 地址字符，防止把 shell 元字符带进 root 执行的 iptables。
check_ip() {
  case "$1" in
    ''|*[!0-9a-fA-F.:/]*) die "非法 IP/CIDR: $1" ;;
  esac
}

ensure_chain() {
  if [ "$DRY_RUN" = 1 ]; then
    echo '# (dry-run) 必要时创建共享链并挂到 FORWARD：'
    printf '+ %s -N %s\n' "$IPT" "$CHAIN"
    printf '+ %s -C FORWARD -j %s || %s -I FORWARD 1 -j %s\n' "$IPT" "$CHAIN" "$IPT" "$CHAIN"
    return 0
  fi
  if ! run -n -L "$CHAIN" >/dev/null 2>&1; then
    run -N "$CHAIN"
  fi
  if ! run -C FORWARD -j "$CHAIN" >/dev/null 2>&1; then
    run -I FORWARD 1 -j "$CHAIN"
  fi
}

# clear_container_rules 只删除本容器标签的规则（保留其它容器的），保证重复
# apply 幂等且不会清空共享链。
clear_container_rules() {
  [ -n "$container" ] || return 0
  tag="${TAG_PREFIX}${container}"
  if [ "$DRY_RUN" = 1 ]; then
    echo "# (dry-run) 清理旧规则: $tag"
    return 0
  fi
  # 只删除注释里**精确**等于本容器标签的规则。不能用 *"$tag"* 做子串匹配：
  # container=foo 会命中 artex-egress:foobar-...，把别的容器规则一起删掉。
  # 容器名字符集已在入口校验，eval 的输入只来自本机 iptables -S。
  "$IPT" -S "$CHAIN" 2>/dev/null | while IFS= read -r rule; do
    case "$rule" in
      -A\ *) ;;
      *) continue ;;
    esac
    comment=$(printf '%s\n' "$rule" | sed -n 's/.*--comment "\([^"]*\)".*/\1/p')
    case "$comment" in
      "${tag}-established"|"${tag}-lab"|"${tag}-allow"|"${tag}-log"|"${tag}-deny")
        eval "$IPT -D ${rule#-A }" ;;
    esac
  done
}

# add_rule 的注释标签必须包含容器名，remove/re-apply 才能只清理本容器的规则。
apply_for_ip() {
  src="$1"
  check_ip "$src"
  id="${container:-$container_ip}"
  # 1) 回包与同编排网络（靶场/数据库）始终放行。
  run -A "$CHAIN" -s "$src" -m comment --comment "$(q "${TAG_PREFIX}${id}-established")" \
    -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  for subnet in $allow_lab $(auto_lab_subnets); do
    check_ip "$subnet"
    run -A "$CHAIN" -s "$src" -d "$subnet" -m comment --comment "$(q "${TAG_PREFIX}${id}-lab")" -j ACCEPT
  done

  # 2) 显式目的地（LLM API 等）。带 :port 时只放行该 TCP 端口。
  for dest in $allow_dests; do
    check_ip "${dest%%:*}"
    case "$dest" in
      *:*)
        addr="${dest%:*}"
        port="${dest##*:}"
        case "$port" in ''|*[!0-9]*) die "非法端口: $dest" ;; esac
        run -A "$CHAIN" -s "$src" -d "$addr" -p tcp --dport "$port" \
          -m comment --comment "$(q "${TAG_PREFIX}${id}-allow")" -j ACCEPT
        ;;
      *)
        run -A "$CHAIN" -s "$src" -d "$dest" \
          -m comment --comment "$(q "${TAG_PREFIX}${id}-allow")" -j ACCEPT
        ;;
    esac
  done

  # 3) 其余出站：限速记录后拒绝（DROP 会静默超时，REJECT 让 agent 立即拿到
  #    明确失败，避免它的工具在不可达目标上消耗大段超时）。
  run -A "$CHAIN" -s "$src" -m limit --limit 10/minute \
    -m comment --comment "$(q "${TAG_PREFIX}${id}-log")" \
    -j LOG --log-prefix "artex-egress-drop: " --log-level 4
  run -A "$CHAIN" -s "$src" -m comment --comment "$(q "${TAG_PREFIX}${id}-deny")" \
    -j REJECT --reject-with icmp-admin-prohibited
}

case "$cmd" in
  apply)
    # 先按容器名清一次旧规则，再逐 IP 安装：容器可能同时挂多个网络，不能在
    # 循环里反复 clear（后一次会把前一次刚装的规则删掉）。
    clear_container_rules
    ensure_chain
    for ip in $(container_ips); do
      [ -n "$ip" ] || continue
      apply_for_ip "$ip"
      echo "artex-egress: 已为容器 ${container:-$container_ip}（$ip）安装默认拒绝规则"
    done
    ;;
  remove)
    clear_container_rules
    if [ "$DRY_RUN" != 1 ] && [ -n "$container" ]; then
      # 共享链若已空则一并清理（不影响其它容器）。
      if "$IPT" -S "$CHAIN" 2>/dev/null | grep -q '^-A '; then :; else
        "$IPT" -D FORWARD -j "$CHAIN" 2>/dev/null || true
        "$IPT" -F "$CHAIN" 2>/dev/null || true
        "$IPT" -X "$CHAIN" 2>/dev/null || true
      fi
    fi
    echo "artex-egress: 已移除 ${container:-$container_ip} 的出站规则"
    ;;
  check)
    "$IPT" -S "$CHAIN" 2>/dev/null || { echo "链 $CHAIN 不存在" >&2; exit 1; }
    ;;
esac
