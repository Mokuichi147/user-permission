use std::sync::RwLock;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::database::Principal;
use crate::error::{Error, Result};
use crate::permission::PermissionSet;

pub(crate) struct RelayBackend {
    client: reqwest::Client,
    base_url: String,
    token: RwLock<Option<String>>,
    /// Stored client-credentials, set by `login_client_credentials`, used to
    /// transparently re-issue the access token when a request gets a 401.
    client_creds: RwLock<Option<(String, String)>>,
    /// 接続先サーバーの識別子 (server_id) の pin。初回応答で TOFU 記録するか、
    /// `Database::open_relay_pinned` で明示設定する。以後の応答と不一致なら
    /// 内部トークン・資格情報を破棄して `Error::RelayServerMismatch` を返し、
    /// 「リレー先を切り替えたら別サーバーの同じユーザー ID にログインできて
    /// しまう」事故を防ぐ。
    server_id: RwLock<Option<String>>,
}

impl RelayBackend {
    pub(crate) fn new(url: &str) -> Result<Self> {
        // Normalise base URL (no trailing slash) and validate.
        let parsed = url::Url::parse(url)?;
        let base_url = parsed.as_str().trim_end_matches('/').to_string();
        Ok(Self {
            client: reqwest::Client::builder()
                .use_preconfigured_tls(tls_client_config(webpki_root_store())?)
                .build()?,
            base_url,
            token: RwLock::new(None),
            client_creds: RwLock::new(None),
            server_id: RwLock::new(None),
        })
    }

    pub(crate) fn pin_server_id(&self, server_id: &str) {
        *self
            .server_id
            .write()
            .expect("relay server_id lock poisoned") = Some(server_id.to_string());
    }

    pub(crate) fn pinned_server_id(&self) -> Option<String> {
        self.server_id.read().ok().and_then(|g| g.clone())
    }

    /// サーバー応答に含まれる server_id を pin と照合する。未 pin なら記録
    /// (TOFU)、不一致なら保持しているトークン・資格情報を破棄してエラー。
    fn check_server_id(&self, actual: &str) -> Result<()> {
        let mut guard = self
            .server_id
            .write()
            .expect("relay server_id lock poisoned");
        match guard.as_deref() {
            Some(expected) if expected != actual => {
                let expected = expected.to_string();
                drop(guard);
                self.set_token(None);
                *self
                    .client_creds
                    .write()
                    .expect("relay creds lock poisoned") = None;
                Err(Error::RelayServerMismatch {
                    expected,
                    actual: actual.to_string(),
                })
            }
            Some(_) => Ok(()),
            None => {
                *guard = Some(actual.to_string());
                Ok(())
            }
        }
    }

    /// pin 済みの server_id を返す。未取得なら `GET /server-info` で取得して
    /// pin する。
    pub(crate) async fn fetch_server_id(&self) -> Result<String> {
        if let Some(id) = self.pinned_server_id() {
            return Ok(id);
        }
        let body: Value = self.request_json("GET", "/server-info", None, None).await?;
        let id = body
            .get("server_id")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Relay {
                status: 200,
                body: "no server_id in /server-info response".into(),
            })?
            .to_string();
        self.check_server_id(&id)?;
        Ok(id)
    }

    pub(crate) fn set_token(&self, token: Option<String>) {
        let mut guard = self.token.write().expect("relay token lock poisoned");
        *guard = token;
    }

    fn current_token(&self) -> Option<String> {
        self.token.read().ok().and_then(|g| g.clone())
    }

    fn current_creds(&self) -> Option<(String, String)> {
        self.client_creds.read().ok().and_then(|g| g.clone())
    }

    /// Resolve which bearer token to use for a request: prefer the per-call
    /// `override_token` if provided, otherwise fall back to the internally
    /// stored token (set via `login` or `set_token`). Returns `None` if neither
    /// is available, in which case no `Authorization` header should be sent.
    pub(crate) fn resolve_auth(&self, override_token: Option<&str>) -> Option<String> {
        override_token
            .map(str::to_owned)
            .or_else(|| self.current_token())
    }

    pub(crate) async fn login(&self, username: &str, password: &str) -> Result<String> {
        let url = format!("{}/token", self.base_url);
        let resp = self
            .client
            .post(&url)
            .form(&[("username", username), ("password", password)])
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Relay { status, body });
        }
        let body: Value = resp.json().await?;
        let token = body
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Relay {
                status: 200,
                body: "no access_token in response".into(),
            })?
            .to_string();
        // トークンを保存する前に発行元サーバーを検証する。不一致なら
        // このトークンは別サーバーのものなので破棄される。
        if let Some(server_id) = body.get("server_id").and_then(Value::as_str) {
            self.check_server_id(server_id)?;
        }
        self.set_token(Some(token.clone()));
        Ok(token)
    }

    /// Authenticate as a service via the OAuth2 client-credentials grant. The
    /// issued access token is stored, and the credentials are retained so the
    /// token can be refreshed transparently when a later request returns 401.
    pub(crate) async fn login_client_credentials(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<String> {
        let token = self.fetch_client_token(client_id, client_secret).await?;
        self.set_token(Some(token.clone()));
        *self
            .client_creds
            .write()
            .expect("relay creds lock poisoned") = Some((client_id.into(), client_secret.into()));
        Ok(token)
    }

    async fn fetch_client_token(&self, client_id: &str, client_secret: &str) -> Result<String> {
        let url = format!("{}/token", self.base_url);
        let resp = self
            .client
            .post(&url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_secret", client_secret),
            ])
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Relay { status, body });
        }
        let body: Value = resp.json().await?;
        if let Some(server_id) = body.get("server_id").and_then(Value::as_str) {
            self.check_server_id(server_id)?;
        }
        body.get("access_token")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error::Relay {
                status: 200,
                body: "no access_token in response".into(),
            })
    }

    /// Execute a JSON request and decode the response as `T`. If `auth` is
    /// `Some(token)`, attaches `Authorization: Bearer <token>`; if `None`, no
    /// `Authorization` header is sent. Callers typically obtain the value via
    /// [`Self::resolve_auth`] so per-call tokens take precedence over the
    /// internally stored token.
    pub(crate) async fn request_json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        auth: Option<&str>,
    ) -> Result<T> {
        let resp = self.send(method, path, body, auth).await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Relay { status, body });
        }
        Ok(resp.json().await?)
    }

    /// Resolve `token` to its [`Principal`] and effective permissions via
    /// `POST /introspect`. The permissions are `None` when the server predates
    /// them, so callers can tell "none granted" from "unknown". Returns
    /// `Ok(None)` when the token is rejected (401), mirroring the local backend
    /// which returns `None` for an invalid/expired token rather than erroring.
    pub(crate) async fn introspect(
        &self,
        token: &str,
    ) -> Result<Option<(Principal, Option<PermissionSet>)>> {
        let resp = self.send("POST", "/introspect", None, Some(token)).await?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Relay { status, body });
        }
        let body: Value = resp.json().await?;
        // 応答は `{ "server_id": ..., "principal": {...} }`。サーバーの
        // すり替わりは設定ミスとして明示的にエラーにする(黙って 401 相当の
        // `Ok(None)` にはしない)。
        if let Some(server_id) = body.get("server_id").and_then(Value::as_str) {
            self.check_server_id(server_id)?;
        }
        let principal = body.get("principal").cloned().ok_or_else(|| Error::Relay {
            status: 200,
            body: "no principal in /introspect response".into(),
        })?;
        let invalid = |what: &str, e: serde_json::Error| Error::Relay {
            status: 200,
            body: format!("invalid {what} in /introspect response: {e}"),
        };
        let principal =
            serde_json::from_value(principal).map_err(|e| invalid("principal", e))?;
        let permissions = body
            .get("permissions")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| invalid("permissions", e))?;
        Ok(Some((principal, permissions)))
    }

    /// Like `request_json` but returns `Ok(None)` on 404.
    pub(crate) async fn request_json_opt<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        auth: Option<&str>,
    ) -> Result<Option<T>> {
        let resp = self.send(method, path, body, auth).await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Relay { status, body });
        }
        Ok(Some(resp.json().await?))
    }

    /// Returns `true` for 204 (No Content) and `false` for 404. Anything else —
    /// a refusal (401/403), a conflict such as removing the last admin (409), or
    /// a server error — is an `Err`, so callers never mistake it for "not found".
    pub(crate) async fn request_no_content(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        auth: Option<&str>,
    ) -> Result<bool> {
        let resp = self.send(method, path, body, auth).await?;
        match resp.status().as_u16() {
            204 => Ok(true),
            404 => Ok(false),
            status => Err(Error::Relay {
                status,
                body: resp.text().await.unwrap_or_default(),
            }),
        }
    }

    /// Returns `true` for `expected`, and `false` for 404 / 409 (missing target
    /// or already present). Anything else is an `Err`.
    pub(crate) async fn request_no_content_strict(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        auth: Option<&str>,
        expected: u16,
    ) -> Result<bool> {
        let resp = self.send(method, path, body, auth).await?;
        match resp.status().as_u16() {
            status if status == expected => Ok(true),
            404 | 409 => Ok(false),
            status => Err(Error::Relay {
                status,
                body: resp.text().await.unwrap_or_default(),
            }),
        }
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        auth: Option<&str>,
    ) -> Result<reqwest::Response> {
        let resp = self.send_once(method, path, body.clone(), auth).await?;
        if resp.status() != reqwest::StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }
        // Only refresh when the request used the internally stored token (not a
        // per-call override) and we hold client credentials.
        let used_stored = match auth {
            Some(a) => Some(a.to_string()) == self.current_token(),
            None => true,
        };
        if !used_stored {
            return Ok(resp);
        }
        let Some((client_id, secret)) = self.current_creds() else {
            return Ok(resp);
        };
        let token = self.fetch_client_token(&client_id, &secret).await?;
        self.set_token(Some(token.clone()));
        self.send_once(method, path, body, Some(&token)).await
    }

    async fn send_once(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        auth: Option<&str>,
    ) -> Result<reqwest::Response> {
        let url = format!("{}{}", self.base_url, path);
        let m = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| Error::InvalidArgument(e.to_string()))?;
        let mut req = self.client.request(m, &url);
        if let Some(token) = auth {
            req = req.bearer_auth(token);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        Ok(req.send().await?)
    }
}

/// リレー先への HTTPS 接続に使う TLS 設定を組み立てる。
///
/// 暗号プロバイダとして aws-lc-rs を明示的に渡し、鍵交換ではポスト量子
/// ハイブリッド方式 `X25519MLKEM768` を最優先で提示する。リレーの通信路には
/// パスワードやクライアントシークレット、トークンが流れるため、通信を今
/// 記録して将来解読する攻撃 (harvest now, decrypt later) への対策になる。
/// 接続先が ML-KEM に未対応でも、従来の X25519 / ECDHE で接続できる。
///
/// プロトコルは TLS 1.3 に限定する (NSA の勧告 "Immediate Actions to Push
/// Toward Post-Quantum" に沿う)。ハイブリッド鍵交換は TLS 1.3 でしか使えず、
/// TLS 1.2 への格下げを許すとポスト量子の保護が外れるため。
///
/// プロセス全体の既定プロバイダは変更しない (ライブラリ利用側の設定を
/// 尊重するため)。
pub(crate) fn tls_client_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig> {
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::InvalidArgument(format!("TLS configuration error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // reqwest 自身が組み立てる場合と同じ ALPN (http2 機能は無効なので HTTP/1.1 のみ)。
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// reqwest の `rustls-tls` 既定と同じ信頼アンカー (Mozilla のルート証明書集)。
fn webpki_root_store() -> rustls::RootCertStore {
    rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_config_prefers_post_quantum_hybrid() {
        let config = tls_client_config(webpki_root_store()).unwrap();
        let groups: Vec<_> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
        // 未対応サーバー向けに従来方式も残っていること。
        assert!(groups.contains(&rustls::NamedGroup::X25519));
    }

    /// 自己署名証明書でローカルの TLS サーバーを立て、指定した鍵交換
    /// グループ・プロトコルだけを許可した状態でハンドシェイクする。
    /// 成功すれば合意した (プロトコル, 鍵交換グループ) を返す。
    async fn handshake(
        server_groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
        server_versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> std::io::Result<(rustls::ProtocolVersion, rustls::NamedGroup)> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

        let mut server_provider = rustls::crypto::aws_lc_rs::default_provider();
        server_provider.kx_groups = server_groups.to_vec();
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(server_versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            // 失敗ケースではサーバー側のハンドシェイクもエラーになる。
            if let Ok(mut tls) = acceptor.accept(tcp).await {
                let mut buf = [0u8; 1];
                let _ = tls.read_exact(&mut buf).await;
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let connector =
            tokio_rustls::TlsConnector::from(Arc::new(tls_client_config(roots).unwrap()));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let result = match connector.connect(name, tcp).await {
            Ok(mut tls) => {
                let conn = tls.get_ref().1;
                let version = conn.protocol_version().expect("protocol negotiated");
                let group = conn
                    .negotiated_key_exchange_group()
                    .expect("key exchange group negotiated")
                    .name();
                tls.write_all(b"x").await.unwrap();
                Ok((version, group))
            }
            Err(e) => Err(e),
        };
        server.await.unwrap();
        result
    }

    const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    const TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

    #[tokio::test]
    async fn handshake_uses_hybrid_kx_when_server_supports_it() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let (version, group) = handshake(
            &[kx_group::X25519MLKEM768, kx_group::X25519],
            rustls::DEFAULT_VERSIONS,
        )
        .await
        .unwrap();
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn handshake_falls_back_to_classical_kx() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let (_, group) = handshake(&[kx_group::X25519], TLS13_ONLY).await.unwrap();
        assert_eq!(group, rustls::NamedGroup::X25519);
    }

    #[tokio::test]
    async fn handshake_rejects_tls12_only_server() {
        use rustls::crypto::aws_lc_rs::kx_group;
        // ハイブリッド鍵交換の使えない TLS 1.2 への格下げは許さない。
        let result = handshake(&[kx_group::X25519MLKEM768, kx_group::X25519], TLS12_ONLY).await;
        assert!(result.is_err());
    }

    #[test]
    fn resolve_auth_prefers_override() {
        let backend = RelayBackend::new("http://example.com").unwrap();
        backend.set_token(Some("stored".into()));
        assert_eq!(
            backend.resolve_auth(Some("per-call")),
            Some("per-call".to_string())
        );
    }

    #[test]
    fn resolve_auth_falls_back_to_stored() {
        let backend = RelayBackend::new("http://example.com").unwrap();
        backend.set_token(Some("stored".into()));
        assert_eq!(backend.resolve_auth(None), Some("stored".to_string()));
    }

    #[test]
    fn resolve_auth_returns_none_without_token() {
        let backend = RelayBackend::new("http://example.com").unwrap();
        assert_eq!(backend.resolve_auth(None), None);
    }
}
