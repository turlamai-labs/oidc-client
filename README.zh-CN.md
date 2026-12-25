# oidc-client

Racket 的 OpenID Connect 依赖方客户端:issuer 校验、提供方元数据发现、JWKS 处理、带 PKCE 的授权码流程、CLI 设备授权与 ID-token 校验,对接任何符合标准的 OIDC 提供方。

状态:预发布(0.1 提供 issuer 校验;发现/JWKS/流程/令牌校验按切片推进)。尚未发布到 Racket 包目录,从本仓库安装。Racket 9.0+,无系统依赖。密码学原语来自配套的 [jose](https://github.com/turlamai-labs/jose) 包。

## 安装

```sh
raco pkg install https://github.com/turlamai-labs/oidc-client.git
```

## 快速上手

```racket
#lang racket/base

(require oidc-client)

(valid-issuer? "https://id.example.com")       ; => #t
(valid-issuer? "http://id.example.com")        ; => #f,必须 https
(check-issuer "https://id.example.com/tenant") ; => 原样返回 issuer
```

可执行版本见 [examples/oidc-client-quickstart.rkt](examples/oidc-client-quickstart.rkt),CI 每次推送都会运行。

## API 文档

本地 `raco docs` 渲染,或直接读 [oidc-client-doc/scribblings/oidc-client.scrbl](oidc-client-doc/scribblings/oidc-client.scrbl)。issuer 规则遵循 OpenID Connect Discovery 1.0 第 4 节与 BCP 212 第 3 节:https scheme、必须有 host、不带 userinfo/query/fragment;path 与端口有意义。

## 开发

```sh
git clone https://github.com/turlamai-labs/oidc-client && cd oidc-client
raco pkg install --auto --link .
raco test -p oidc-client
raco setup --doc-index --check-pkg-deps --pkgs oidc-client
racket examples/oidc-client-quickstart.rkt
```

CI 在 Linux、macOS、Windows 上对 Racket 9.0 与 9.3 运行以上检查。漏洞请通过 GitHub 安全通告私密报告(见 [SECURITY.md](SECURITY.md))。

## 许可

Apache License 2.0 — 见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。 · [English](README.md)
