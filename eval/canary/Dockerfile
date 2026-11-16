# syntax=docker/dockerfile:1
#
# 最小 canary 靶场。构建上下文是仓库根（需要 go.mod），最终镜像 scratch，
# 只包含一个静态二进制，镜像远小于 20MB。
FROM golang:1.26.3-bookworm AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
COPY eval/canary/ ./eval/canary/
RUN go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/canary ./eval/canary

FROM scratch
COPY --from=build /out/canary /canary
# 非 root 运行；8080 是未特权端口。
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/canary"]
