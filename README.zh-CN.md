# oidc-client

Racket 的 OpenID Connect 依赖方客户端:issuer 校验、提供方元数据发现、JWKS 处理、带 PKCE 的授权码流程、CLI 设备授权与 ID-token 校验,对接任何符合标准的 OIDC 提供方。

状态:预发布(0.6 提供 issuer 校验、提供方元数据发现、JWKS 缓存与密钥选择、ID-token 校验、keel 结构化错误边界、带 loopback 监听器的授权码 + PKCE 流程、设备授权流程)。尚未发布到 Racket 包目录,从本仓库安装。Racket 9.0+,无系统依赖。密码学原语与 JWK 解析来自配套的 [jose](https://github.com/turlamai-labs/jose) 包,结构化错误来自 [keel](https://github.com/turlamai-labs/keel),两者都尚未上包目录,请先安装。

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

;; 授权码 + PKCE:构造请求、打开 URL、接住重定向 query
(define request (make-authorization-request metadata "client-1" "https://app.example.com/cb"))
(authorization-request-url request)           ; 用户的浏览器打开这里
(define tokens
  (complete-authorization request (parse-authorization-response "code=...&state=...")
                          metadata "client-1" keys))
(id-token-subject (token-response-id-token tokens))

;; 之后用 refresh grant 续期会话(RFC 6749 §6)
(define tokens (refresh-tokens metadata "client-1" (token-response-refresh-token tokens) keys))

;; 原生应用:一次性 loopback 监听器提供 redirect URI
(define listener (make-loopback-listener))
(define native-request
  (make-authorization-request metadata "client-1" (loopback-listener-redirect-uri listener)))
(define query (accept-loopback-callback listener)) ; 阻塞到浏览器回调

;; CLI:设备授权
(define grant (start-device-authorization metadata "client-1"))
(device-authorization-user-code grant)
(poll-device-token metadata grant "client-1" keys)
```

提供方元数据或 ID-token 不满足规则时,`discover-issuer` 与 `verify-id-token` 抛出带 problem symbol 的 `exn:fail:oidc`(如 `'issuer-mismatch`、`'missing-field`、`'signature`、`'expired`);可用 `#:get` 注入自己的 HTTP getter,用 `#:algorithms` 放宽令牌算法白名单(默认 `'(RS256)`)。

PKCE 一律 S256(RFC 7636),不声明 S256 的提供方会被拒绝;redirect URI 只允许 https 或 loopback 地址;重定向带回的 `state` 必须与请求一致;token 端点返回的 ID-token 先按 JWKS 客户端和请求的 nonce 校验,再交给调用方。可用 `#:post` 注入 token 端点的传输。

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
