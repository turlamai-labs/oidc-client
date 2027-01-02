# oidc-client

Racket 的 OpenID Connect 依赖方客户端:issuer 校验、提供方元数据发现、JWKS 处理、带 PKCE 的授权码流程、CLI 设备授权与 ID-token 校验,对接任何符合标准的 OIDC 提供方。

状态:预发布(0.5 提供 issuer 校验、提供方元数据发现、JWKS 缓存与密钥选择、ID-token 校验、keel 结构化错误边界;流程按切片推进)。尚未发布到 Racket 包目录,从本仓库安装。Racket 9.0+,无系统依赖。密码学原语与 JWK 解析来自配套的 [jose](https://github.com/turlamai-labs/jose) 包,结构化错误来自 [keel](https://github.com/turlamai-labs/keel),两者都尚未上包目录,请先安装。

## 安装

```sh
raco pkg install --auto https://github.com/turlamai-labs/jose.git https://github.com/turlamai-labs/keel.git
raco pkg install https://github.com/turlamai-labs/oidc-client.git
```

## 快速上手

```racket
#lang racket/base

(require oidc-client)

(valid-issuer? "https://id.example.com")       ; => #t
(valid-issuer? "http://id.example.com")        ; => #f,必须 https
(check-issuer "https://id.example.com/tenant") ; => 原样返回 issuer

(discovery-url "https://id.example.com")
;; => "https://id.example.com/.well-known/openid-configuration"

;; 只有显式调用才走网络;文档里的 issuer 必须与请求的一致
(define metadata (discover-issuer "https://id.example.com"))
(provider-metadata-authorization-endpoint metadata)

;; 密钥集有缓存,按时间刷新;遇到未知 kid 会限频刷新一次以跟上轮换
(define keys (make-jwks-client (provider-metadata-jwks-uri metadata)))

;; ID-token 端到端校验:头部白名单、按 kid 选 key、验签、iss/aud/azp、
;; 带显式时钟偏移的时间声明、nonce 绑定
(define id-token
  (verify-id-token id-token-string "https://id.example.com" "client-1" keys
                   #:nonce expected-nonce))
(id-token-subject id-token)
```

提供方元数据或 ID-token 不满足规则时,`discover-issuer` 与 `verify-id-token` 抛出带 problem symbol 的 `exn:fail:oidc`(如 `'issuer-mismatch`、`'missing-field`、`'signature`、`'expired`);可用 `#:get` 注入自己的 HTTP getter,用 `#:algorithms` 放宽令牌算法白名单(默认 `'(RS256)`)。

操作层(CLI、MCP、GUI)返回 keel 值而不是让异常冒出:`(require oidc-client/keel)`,把调用包进 `with-keel-errors`。每个 problem symbol 对应一个可移植的 `err-<problem>` 错误码(如 `"err-issuer-mismatch"`),错误的 data map 以 keel 值携带 `problem` 与 `detail`。

可执行版本见 [examples/oidc-client-quickstart.rkt](examples/oidc-client-quickstart.rkt),CI 每次推送都会运行。

## API 文档

本地 `raco docs` 渲染,或直接读 [oidc-client-doc/scribblings/oidc-client.scrbl](oidc-client-doc/scribblings/oidc-client.scrbl)。issuer 规则遵循 OpenID Connect Discovery 1.0 第 4 节与 BCP 212 第 3 节:https scheme、必须有 host、不带 userinfo/query/fragment;path 与端口有意义。发现遵循 Discovery 第 4.1–4.3 节:文档 issuer 必须与请求 issuer 完全一致,必需端点必须是 https URL,拉取只接受 200 的 `application/json` 响应且不超过 1 MiB(不跟随重定向;默认 30 秒超时,可用 `#:timeout` 调整)。ID-token 遵循 OpenID Connect Core 1.0 第 3.1.3.7 节:算法必须在 `#:algorithms` 内(默认 `'(RS256)`),`alg: none` 一律拒绝,签名用按 kid 选出的密钥验证,`exp`/`nbf`/`iat` 允许 `#:clock-skew-seconds`(默认 60,设 `0` 关闭)。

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
