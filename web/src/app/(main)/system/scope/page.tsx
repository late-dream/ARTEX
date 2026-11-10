"use client";

import * as React from "react";

import {
  BanIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SaveIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  ScopeAuditEntry,
  ScopeAuditPage,
  ScopeCheckResult,
  ScopeMode,
  ScopePolicy,
  ScopePolicyDiff,
  ScopeState,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// 审计页单次拉取的条数：后端默认 200、上限 1000；这里固定 200 够首屏。
const AUDIT_LIMIT = 200;
// 自动刷新间隔（需求里的"可选 10s 轮询"）。
const AUDIT_REFRESH_MS = 10_000;
// 检查区默认目标：lab 里的靶场容器名（不是真实域名）。
const DEFAULT_CHECK_URL = "http://vulnlab:3000";

const MODE_META: Record<ScopeMode, { label: string; className: string }> = {
  off: { label: "off · 已关闭", className: "border-border bg-muted text-muted-foreground" },
  lab: {
    label: "lab · 仅限靶场",
    className: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400",
  },
  authorized: {
    label: "authorized · 白名单",
    className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  },
};

const LAYER_LABELS: Record<string, string> = {
  guard: "工具层",
  proxy: "代理层",
  http: "直连 HTTP",
  preflight: "预检",
};

const LAYER_OPTIONS = [
  { value: "all", label: "全部层级" },
  { value: "guard", label: "工具层 · guard" },
  { value: "proxy", label: "代理层 · proxy" },
  { value: "http", label: "直连 HTTP" },
  { value: "preflight", label: "预检 · preflight" },
];

const inputHint = "示例只使用 127.0.0.1 / 192.0.2.0/24 等保留或内网地址，不要填真实公网目标。";

function modeMeta(mode?: ScopeMode) {
  return mode ? MODE_META[mode] : MODE_META.off;
}

function prettyJSON(value: unknown): string {
  try {
    const text = JSON.stringify(value, null, 2);
    return typeof text === "string" ? text : "{}";
  } catch {
    return "{}";
  }
}

function fmtTime(value?: string) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

// diffSummary 把 validate 返回的摘要翻成一行中文（页面只做提示，不参与保存决策）。
function diffSummary(diff: ScopePolicyDiff): string {
  const parts: string[] = [];
  if (diff.mode_from !== diff.mode_to) parts.push(`模式 ${diff.mode_from} → ${diff.mode_to}`);
  if (diff.allow_from !== diff.allow_to) parts.push(`allow ${diff.allow_from} → ${diff.allow_to} 条`);
  if (diff.deny_from !== diff.deny_to) parts.push(`deny ${diff.deny_from} → ${diff.deny_to} 条`);
  if (diff.budget_changed) parts.push("预算参数有变化");
  if (diff.window_changed) parts.push("时间窗口有变化");
  return parts.length > 0 ? parts.join(" · ") : "规则内容有变化";
}

function StatusItem({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("flex min-w-0 flex-col gap-1", className)}>
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className="min-w-0 text-sm">{children}</dd>
    </div>
  );
}

function DecisionBadge({ decision }: { decision: string }) {
  const allow = decision === "allow";
  return (
    <Badge
      className={
        allow
          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
          : "border-destructive/40 bg-destructive/10 text-destructive"
      }
    >
      {allow ? "放行" : "拦截"}
    </Badge>
  );
}

export default function SystemScopePage() {
  // 进程级状态（GET /api/scope）。
  const [state, setState] = React.useState<ScopeState | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");

  // 策略编辑器。
  const [draft, setDraft] = React.useState("");
  const [dirty, setDirty] = React.useState(false);
  const [validating, setValidating] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [validateMsg, setValidateMsg] = React.useState<{ ok: boolean; text: string } | null>(null);
  const [pendingPolicy, setPendingPolicy] = React.useState<ScopePolicy | null>(null);
  const [confirmOpen, setConfirmOpen] = React.useState(false);

  // 快速检查。
  const [checkURL, setCheckURL] = React.useState(DEFAULT_CHECK_URL);
  const [checking, setChecking] = React.useState(false);
  const [checkResult, setCheckResult] = React.useState<ScopeCheckResult | null>(null);

  // 审计表格。
  const [audit, setAudit] = React.useState<ScopeAuditPage>({ entries: [], total: 0, allow: 0, deny: 0 });
  const [auditLoading, setAuditLoading] = React.useState(false);
  const [decisionFilter, setDecisionFilter] = React.useState<"all" | "allow" | "deny">("all");
  const [layerFilter, setLayerFilter] = React.useState("all");
  const [autoRefresh, setAutoRefresh] = React.useState(false);

  const loadState = React.useCallback(async () => {
    setLoadError("");
    try {
      const next = await api.scope();
      // mock/异常后端可能返回 {}：这里显式判空，避免页面读到 undefined 崩溃。
      if (!next || typeof next !== "object" || !next.policy) {
        throw new Error("后端未返回策略数据，请确认服务已启动");
      }
      setState(next);
      setDraft(prettyJSON(next.policy));
      setDirty(false);
    } catch (e) {
      setLoadError((e as Error).message || "加载授权范围状态失败");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadAudit = React.useCallback(async () => {
    setAuditLoading(true);
    try {
      const page = await api.scopeAudit({
        limit: AUDIT_LIMIT,
        decision: decisionFilter === "all" ? undefined : decisionFilter,
        layer: layerFilter === "all" ? undefined : layerFilter,
      });
      setAudit(page);
    } catch (e) {
      toast.error(`加载审计失败：${(e as Error).message || "未知错误"}`);
    } finally {
      setAuditLoading(false);
    }
  }, [decisionFilter, layerFilter]);

  React.useEffect(() => {
    void loadState();
  }, [loadState]);

  React.useEffect(() => {
    void loadAudit();
  }, [loadAudit]);

  // 可选轮询：默认关闭，避免审计页在后台持续打请求；开启后每 10s 拉一次当前过滤条件。
  React.useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadAudit();
    }, AUDIT_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadAudit]);

  // parseDraft 只解析 JSON 文本；失败时把中文错误写进校验提示，不动编辑器内容。
  const parseDraft = (): unknown | null => {
    try {
      return JSON.parse(draft) as unknown;
    } catch (e) {
      const text = `策略不是合法 JSON：${(e as Error).message || "解析失败"}`;
      setValidateMsg({ ok: false, text });
      toast.error("策略不是合法 JSON");
      return null;
    }
  };

  const doValidate = async () => {
    const parsed = parseDraft();
    if (parsed === null) return;
    if (typeof parsed !== "object" || Array.isArray(parsed)) {
      setValidateMsg({ ok: false, text: "策略必须是 JSON 对象" });
      return;
    }
    setValidating(true);
    setValidateMsg(null);
    try {
      const result = await api.scopeValidate(parsed);
      const diff = result.diff ? ` · ${diffSummary(result.diff)}` : " · 与当前策略一致";
      setValidateMsg({ ok: true, text: `校验通过 · digest=${result.digest}${diff}` });
      toast.success("策略校验通过");
    } catch (e) {
      setValidateMsg({ ok: false, text: (e as Error).message || "校验失败" });
      toast.error("策略校验失败");
    } finally {
      setValidating(false);
    }
  };

  const restorePreset = async () => {
    try {
      const preset = await api.scopePresetLab();
      setDraft(prettyJSON(preset));
      setDirty(true);
      setValidateMsg(null);
      toast.success("已填入默认 lab 策略（尚未保存，请校验后保存）");
    } catch (e) {
      toast.error(`获取默认 lab 策略失败：${(e as Error).message || "未知错误"}`);
    }
  };

  // requestSave 先做纯 JSON 解析，再弹二次确认；真正的校验与写盘交给后端（PUT 内部 ParsePolicy）。
  const requestSave = () => {
    const parsed = parseDraft();
    if (parsed === null) return;
    if (typeof parsed !== "object" || Array.isArray(parsed)) {
      setValidateMsg({ ok: false, text: "策略必须是 JSON 对象" });
      return;
    }
    setPendingPolicy(parsed as ScopePolicy);
    setConfirmOpen(true);
  };

  const confirmSave = async () => {
    if (!pendingPolicy) return;
    setSaving(true);
    try {
      const result = await api.scopeSave(pendingPolicy);
      setConfirmOpen(false);
      setPendingPolicy(null);
      setValidateMsg(null);
      // 通知全局 LAB 横幅刷新（模式可能已切换），避免它显示旧模式直到整页刷新。
      window.dispatchEvent(new Event("artex:scope-updated"));
      toast.success(`策略已保存并热更新（mode=${result.mode} digest=${result.digest}）`);
      await loadState();
      await loadAudit();
    } catch (e) {
      // 显式 -scope-mode off 的进程会返回 409，错误文案由后端给出（中文）。
      toast.error(`保存失败：${(e as Error).message || "未知错误"}`);
    } finally {
      setSaving(false);
    }
  };

  const doCheck = async () => {
    const target = checkURL.trim();
    if (!target) {
      toast.error("请输入要检查的 URL");
      return;
    }
    setChecking(true);
    setCheckResult(null);
    try {
      setCheckResult(await api.scopeCheck({ url: target }));
    } catch (e) {
      toast.error(`检查失败：${(e as Error).message || "未知错误"}`);
    } finally {
      setChecking(false);
    }
  };

  const meta = modeMeta(state?.mode);

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
          <ShieldCheckIcon className="size-5" />
          授权范围
        </h1>
        <p className="text-muted-foreground text-sm">
          以「授权范围（RoE）」约束 Agent 的工具调用与出网目标。仅用于本地隔离授权靶场，不面向真实目标。
        </p>
      </div>

      <Alert className="border-amber-500/40 bg-amber-500/5">
        <ShieldAlertIcon />
        <AlertTitle>安全边界</AlertTitle>
        <AlertDescription>
          授权范围保护的是「这次操作是否落在被授权的目标集合内」，不是漏洞检测能力本身。
          {inputHint}
          即使是 off 模式，云元数据地址与非法目标仍会被拒绝。
        </AlertDescription>
      </Alert>

      {loading && <Skeleton className="h-40 w-full" />}
      {!loading && loadError && (
        <Alert variant="destructive">
          <ShieldAlertIcon />
          <AlertTitle>加载失败</AlertTitle>
          <AlertDescription className="flex flex-wrap items-center gap-3">
            <span>{loadError}</span>
            <Button variant="outline" size="sm" onClick={() => void loadState()}>
              重试
            </Button>
          </AlertDescription>
        </Alert>
      )}
      {!loading && !loadError && state && (
        <>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">当前状态</CardTitle>
              <CardDescription>进程级策略；保存后立即热更新，不需要重启或重建任务。</CardDescription>
            </CardHeader>
            <CardContent>
              <dl className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
                <StatusItem label="模式">
                  <Badge className={meta.className}>{meta.label}</Badge>
                </StatusItem>
                <StatusItem label="策略 digest">
                  <span className="font-mono text-xs">{state.digest || "—"}</span>
                </StatusItem>
                <StatusItem label="累计放行 / 拦截">
                  <span className="tabular-nums">
                    <span className="text-emerald-600 dark:text-emerald-400">{state.stats.allow}</span>
                    <span className="text-muted-foreground"> / </span>
                    <span className="text-destructive">{state.stats.deny}</span>
                  </span>
                </StatusItem>
                <StatusItem label="最近审计窗口 · 拦截数">
                  <span className="tabular-nums">{audit.deny}</span>
                </StatusItem>
                <StatusItem label="策略文件" className="sm:col-span-2 xl:col-span-1">
                  <span className="break-all font-mono text-xs" title={state.path}>
                    {state.path || "—"}
                  </span>
                </StatusItem>
              </dl>
            </CardContent>
          </Card>

          {state.disabled ? (
            <Alert className="border-amber-500/40 bg-amber-500/5">
              <BanIcon />
              <AlertTitle>运行期只读（应急停止中）</AlertTitle>
              <AlertDescription>
                该进程以 <code>-scope-mode off</code> 启动：不会加载策略文件，保存会被拒绝（409）。 重启时去掉该 flag
                即可恢复原策略。
              </AlertDescription>
            </Alert>
          ) : null}

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex min-w-0 flex-col gap-1">
                  <CardTitle className="text-base">策略编辑</CardTitle>
                  <CardDescription>
                    直接编辑策略 JSON。保存前会由后端做 Normalize + Validate，失败会返回带字段定位的中文错误；
                    保存成功后立即热更新。
                  </CardDescription>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => void doValidate()} disabled={validating}>
                    {validating ? <Spinner /> : null}
                    {validating ? "校验中…" : "校验"}
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => void restorePreset()}>
                    <RotateCcwIcon />
                    恢复默认 lab 策略
                  </Button>
                  <Button size="sm" onClick={requestSave} disabled={state.disabled || saving}>
                    <SaveIcon />
                    保存并热更新
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {dirty ? <p className="text-amber-600 text-xs dark:text-amber-400">有未保存的修改</p> : null}
              <Textarea
                aria-label="策略 JSON"
                className="max-h-[60vh] min-h-[360px] resize-y font-mono text-xs leading-5"
                spellCheck={false}
                value={draft}
                onChange={(e) => {
                  setDraft(e.target.value);
                  setDirty(true);
                }}
              />
              {validateMsg ? (
                <Alert
                  className={cn(
                    validateMsg.ok
                      ? "border-emerald-500/40 bg-emerald-500/5 text-emerald-700 dark:text-emerald-400"
                      : undefined,
                  )}
                  variant={validateMsg.ok ? "default" : "destructive"}
                >
                  <AlertTitle>{validateMsg.ok ? "校验结果" : "校验失败"}</AlertTitle>
                  <AlertDescription className={validateMsg.ok ? "text-current/90" : undefined}>
                    {validateMsg.text}
                  </AlertDescription>
                </Alert>
              ) : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">快速检查</CardTitle>
              <CardDescription>
                只做判定：不发目标请求、不写审计、不计数；域名会解析一次（2 秒预算）用于回填 IP。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex flex-col gap-2 sm:flex-row">
                <Input
                  aria-label="检查目标 URL"
                  className="font-mono text-sm"
                  placeholder={DEFAULT_CHECK_URL}
                  value={checkURL}
                  onChange={(e) => setCheckURL(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void doCheck();
                  }}
                />
                <Button className="shrink-0" onClick={() => void doCheck()} disabled={checking}>
                  {checking ? <Spinner /> : <SearchIcon />}
                  {checking ? "检查中…" : "检查"}
                </Button>
              </div>
              {checkResult ? (
                <div className="flex flex-col gap-2 rounded-lg border p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <DecisionBadge decision={checkResult.allow ? "allow" : "deny"} />
                    <code className="font-mono text-xs">{checkResult.code || "—"}</code>
                  </div>
                  <p className="text-sm">{checkResult.reason || "未返回理由"}</p>
                  <p className="text-muted-foreground text-xs">
                    解析 IP：
                    {checkResult.target?.ips?.length
                      ? checkResult.target.ips.join("、")
                      : "未解析到（lab/authorized 下按 fail-closed 拒绝）"}
                  </p>
                </div>
              ) : (
                <p className="text-muted-foreground text-xs">{inputHint}</p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex min-w-0 flex-col gap-1">
                  <CardTitle className="text-base">审计记录</CardTitle>
                  <CardDescription>
                    最新在前；过滤在服务端完成。当前过滤命中 {audit.total} 条（放行 {audit.allow} / 拦截 {audit.deny}
                    ），展示前 {audit.entries.length} 条。
                  </CardDescription>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  <Select value={decisionFilter} onValueChange={(v) => setDecisionFilter(v as typeof decisionFilter)}>
                    <SelectTrigger className="w-32" aria-label="按判定过滤">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">全部判定</SelectItem>
                      <SelectItem value="allow">放行 allow</SelectItem>
                      <SelectItem value="deny">拦截 deny</SelectItem>
                    </SelectContent>
                  </Select>
                  <Select value={layerFilter} onValueChange={setLayerFilter}>
                    <SelectTrigger className="w-36" aria-label="按层级过滤">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {LAYER_OPTIONS.map((option) => (
                        <SelectItem key={option.value} value={option.value}>
                          {option.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <div className="flex items-center gap-2">
                    <Label htmlFor="scope-auto-refresh" className="text-muted-foreground text-xs">
                      自动刷新
                    </Label>
                    <Switch id="scope-auto-refresh" checked={autoRefresh} onCheckedChange={setAutoRefresh} />
                  </div>
                  <Button variant="outline" size="sm" onClick={() => void loadAudit()} disabled={auditLoading}>
                    <RefreshCwIcon className={auditLoading ? "animate-spin" : undefined} />
                    刷新
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              {audit.entries.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <ShieldCheckIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无审计记录</EmptyTitle>
                    <EmptyDescription>
                      当工具调用或出网请求被判定、且命中当前过滤条件时，会在这里显示。可尝试切换过滤条件或稍后刷新。
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="whitespace-nowrap">时间</TableHead>
                      <TableHead>层级</TableHead>
                      <TableHead>工具</TableHead>
                      <TableHead>方法</TableHead>
                      <TableHead>目标</TableHead>
                      <TableHead>判定</TableHead>
                      <TableHead>代码</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {audit.entries.map((entry: ScopeAuditEntry, index) => (
                      // biome-ignore lint/suspicious/noArrayIndexKey: 审计条目没有稳定 ID，时间戳可能同毫秒，index 只作同键后缀
                      <TableRow key={`${entry.ts}-${index}`}>
                        <TableCell className="whitespace-nowrap font-mono text-xs">{fmtTime(entry.ts)}</TableCell>
                        <TableCell className="whitespace-nowrap">
                          {LAYER_LABELS[entry.layer] ?? entry.layer ?? "—"}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">{entry.tool ?? "—"}</TableCell>
                        <TableCell className="whitespace-nowrap">{entry.method ?? "—"}</TableCell>
                        <TableCell className="max-w-[22rem]">
                          <span className="block truncate font-mono text-xs" title={entry.target}>
                            {entry.target ?? "—"}
                          </span>
                        </TableCell>
                        <TableCell>
                          <DecisionBadge decision={entry.decision} />
                        </TableCell>
                        <TableCell className="max-w-[14rem]">
                          <span className="block truncate font-mono text-xs" title={entry.reason}>
                            {entry.code ?? "—"}
                          </span>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </>
      )}

      <AlertDialog
        open={confirmOpen}
        onOpenChange={(next) => {
          setConfirmOpen(next);
          if (!next) setPendingPolicy(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认保存策略？</AlertDialogTitle>
            <AlertDialogDescription>
              保存后会立即热更新当前进程的授权范围（影响后续工具调用与出网判定），并原子写入策略文件。
              请再次确认：本策略只用于本地授权靶场。
            </AlertDialogDescription>
          </AlertDialogHeader>
          {pendingPolicy ? (
            <div className="bg-muted/40 flex flex-col gap-1 rounded-lg border p-3 text-xs">
              <span>
                模式 <span className="font-mono">{String(pendingPolicy.mode ?? "—")}</span>
              </span>
              <span>
                allow <span className="font-mono">{pendingPolicy.allow?.length ?? 0}</span> 条 · deny{" "}
                <span className="font-mono">{pendingPolicy.deny?.length ?? 0}</span> 条
              </span>
            </div>
          ) : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={saving}>取消</AlertDialogCancel>
            <AlertDialogAction disabled={saving} onClick={() => void confirmSave()}>
              {saving ? "保存中…" : "确认保存"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
