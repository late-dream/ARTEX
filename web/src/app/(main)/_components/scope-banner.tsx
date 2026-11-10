"use client";

import * as React from "react";

import Link from "next/link";

import { ShieldAlert, ShieldCheck } from "lucide-react";

import { api } from "@/lib/api";
import type { ScopeState } from "@/lib/types";
import { cn } from "@/lib/utils";

// 横幅只关心 mode/digest，缓存 60s；页面切换由 (main) layout 保持挂载，通常
// 整个会话只请求一次。后端未启动时静默失败并退避 30s，避免每进入一个页面就
// 打一次失败请求、也避免横幅在页面切换时闪烁。
const CACHE_TTL_MS = 60_000;
const FAILURE_BACKOFF_MS = 30_000;

let cached: ScopeState | null = null;
let cacheExpiresAt = 0;
let failedAt = 0;
let inflight: Promise<ScopeState | null> | null = null;

function loadScopeState(force = false): Promise<ScopeState | null> {
  const now = Date.now();
  if (!force) {
    if (cacheExpiresAt > now) return Promise.resolve(cached);
    if (failedAt !== 0 && now - failedAt < FAILURE_BACKOFF_MS) return Promise.resolve(cached);
  }
  // 合并并发请求：多个入口（正文按钮/路由切换）同时挂载时只发一次。
  if (inflight !== null) return inflight;
  inflight = api
    .scope()
    .then((state) => {
      // 空对象（mock/异常后端）按"无状态"处理，不渲染横幅。
      cached = state?.policy ? state : null;
      cacheExpiresAt = Date.now() + CACHE_TTL_MS;
      failedAt = 0;
      return cached;
    })
    .catch(() => {
      // 静默：不 toast、不写 console，保留旧值，避免横幅消失/重现造成抖动。
      failedAt = Date.now();
      return cached;
    })
    .finally(() => {
      inflight = null;
    });
  return inflight;
}

// ScopeBanner 是 (main) 布局顶部的全局授权范围横幅：mode=lab 黄色警告、
// mode=authorized 蓝色信息条、mode=off（或接口不可用）不渲染任何内容。
export function ScopeBanner() {
  const [state, setState] = React.useState<ScopeState | null>(cached);

  React.useEffect(() => {
    let alive = true;
    void loadScopeState().then((next) => {
      if (alive) setState(next);
    });

    // 授权范围页保存策略后会广播该事件（模式可能已切换），横幅立即刷新缓存，
    // 不必等用户手动刷新整页。
    const onScopeUpdated = () => {
      void loadScopeState(true).then((next) => {
        if (alive) setState(next);
      });
    };
    window.addEventListener("artex:scope-updated", onScopeUpdated);
    return () => {
      alive = false;
      window.removeEventListener("artex:scope-updated", onScopeUpdated);
    };
  }, []);

  const mode = state?.mode;
  if (!state || (mode !== "lab" && mode !== "authorized")) return null;

  const lab = mode === "lab";
  return (
    <div className="shrink-0 px-4 pt-3 md:px-6" role="status" aria-live="polite">
      <div
        className={cn(
          "flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border px-3 py-2 text-xs sm:text-sm",
          lab
            ? "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400"
            : "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
        )}
      >
        {lab ? <ShieldAlert className="size-4 shrink-0" /> : <ShieldCheck className="size-4 shrink-0" />}
        <span className="font-semibold tracking-wide">{lab ? "LAB MODE" : "AUTHORIZED MODE"}</span>
        <span className="min-w-0 break-words">
          {lab ? "仅限本地授权靶场；" : "默认拒绝、仅放行策略白名单；"}
          策略 <code className="font-mono text-[0.95em]">{state.digest}</code> 生效中
        </span>
        <Link href="/system/scope" className="underline underline-offset-2 hover:no-underline">
          查看策略
        </Link>
      </div>
    </div>
  );
}
