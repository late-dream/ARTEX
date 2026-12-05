# syntax=docker/dockerfile:1
#
# 从源码构建内嵌前端的 Linux 单二进制，宿主机只需 Docker。
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS frontend
WORKDIR /src/web
COPY web/package*.json ./
RUN --mount=type=cache,target=/root/.npm HUSKY=0 npm ci
COPY web/ ./
RUN npm run build:static

FROM --platform=$BUILDPLATFORM golang:1.26.3-bookworm AS backend
# Go 模块代理。默认仍是官方源，行为与改动前一致；网络受限时用
# `--build-arg GOPROXY=https://goproxy.cn,direct` 覆盖（docker-compose.lab.yml 就是这么做的）。
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=$GOPROXY
# 页面「一键更新」的发布源（owner/repo），由 compose 的 build.args 注入。
# 留空表示本镜像未配置更新源：界面会显示"未配置更新源"并禁用一键更新，
# 而不是像旧版那样去请求一个已下线/不存在的仓库。
ARG ARTEX_UPDATE_REPO=
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
COPY --from=frontend /src/web/out/ ./server/webui/dist/
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -tags embedui \
    -ldflags="-s -w -X github.com/Autumn-27/artex/selfupdate.Repo=${ARTEX_UPDATE_REPO}" \
    -o /out/artex ./cmd/artex

FROM python:3.12-slim-bookworm
# 常用工具：ripgrep / curl / vim，加一批 recon 常备件（按需增删）。
# Node 从 NodeSource 装 20.x：bookworm 自带的 apt nodejs 是 18，Playwright 要求 >=20。
# 注意 nodesource 脚本必须先落盘再执行：`curl | bash` 在下载失败时 bash 仍返回 0，
# 构建会静默退化成 Debian 的 nodejs（没有 npm），直到下一层 `npm not found` 才暴露。
# apt 加 Acquire::Retries：镜像站偶发 502 时自动重试，避免整层构建白跑。
RUN apt-get -o Acquire::Retries=3 update \
    && apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_20.x -o /tmp/nodesource_setup.sh \
    && bash /tmp/nodesource_setup.sh \
    && apt-get -o Acquire::Retries=3 install -y --no-install-recommends nodejs \
    && node --version \
    && npm --version \
    && rm -rf /var/lib/apt/lists/* /tmp/nodesource_setup.sh
# 预装 Playwright MCP 与 CLI（全局），运行时不再 npx 联网下载。
# @playwright/mcp：browser MCP 直接 `npx @playwright/mcp`（已全局装好，无需 -y/@latest）。
# @playwright/cli：提供 playwright-cli，装完顺带 --help 验证可执行。
# 再装 playwright（提供浏览器管理），装完用 --with-deps 预置 chromium 及其系统依赖，
# 这样容器内 MCP/CLI 首次启动即可用，不再联网下载浏览器。
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=backend /out/artex /app/artex
# 守护启动脚本：进程退出后按退出码决定是否重新拉起，页面一键更新靠它完成换装。
# 它同时负责把 SIGTERM 转发给 artex —— docker stop 只把信号发给 PID 1，
# 不转发的话 artex 收不到、做不了优雅关闭，10 秒后被 SIGKILL 硬杀。
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh \
    && mkdir -p /app/auth && ln -s auth/jwt.key /app/jwt.key
COPY skills/ /app/skills/
# data/（SQLite 等）持久化点
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
