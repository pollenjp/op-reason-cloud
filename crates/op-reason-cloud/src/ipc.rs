use chrono::{DateTime, Utc};
use op_reason_cloud_core::aws_sso::AwsCredentials;
use op_reason_cloud_core::gcp::GcpAccessToken;
use op_reason_cloud_core::{
    BrokerError, BrokerStatus, CallerContext, Config, CredentialBroker, OpRunner, SecretString,
};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use zeroize::Zeroize;

/// Maximum JSON line length accepted over local IPC (64 KiB).
const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

/// Platform-specific local IPC endpoint address.
#[derive(Debug, Clone)]
pub enum IpcEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

impl IpcEndpoint {
    pub fn display(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::UnixSocket(p) => p.display().to_string(),
            #[cfg(windows)]
            Self::NamedPipe(name) => name.clone(),
        }
    }
}

/// Resolve the local IPC endpoint for the current OS.
pub fn resolve_endpoint(
    config: &Config,
    override_endpoint: Option<&str>,
) -> Result<IpcEndpoint, BrokerError> {
    #[cfg(unix)]
    {
        if let Some(ep) = override_endpoint {
            return Ok(IpcEndpoint::UnixSocket(PathBuf::from(ep)));
        }
        if let Some(path) = &config.broker.socket_path {
            return Ok(IpcEndpoint::UnixSocket(path.clone()));
        }
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
            && !runtime_dir.is_empty()
        {
            return Ok(IpcEndpoint::UnixSocket(
                PathBuf::from(runtime_dir)
                    .join("op-reason-cloud")
                    .join("broker.sock"),
            ));
        }
        let uid = current_euid();
        Ok(IpcEndpoint::UnixSocket(
            PathBuf::from(format!("/tmp/op-reason-cloud-{uid}")).join("broker.sock"),
        ))
    }

    #[cfg(windows)]
    {
        if let Some(ep) = override_endpoint {
            return Ok(IpcEndpoint::NamedPipe(ep.to_owned()));
        }
        if let Some(pipe) = &config.broker.pipe_name {
            return Ok(IpcEndpoint::NamedPipe(pipe.clone()));
        }
        let raw_user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_owned());
        let safe_user: String = raw_user
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Ok(IpcEndpoint::NamedPipe(format!(
            r"\\.\pipe\op-reason-cloud-{safe_user}"
        )))
    }
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: geteuid() is an async-signal-safe POSIX getter with no preconditions.
    unsafe { libc::geteuid() }
}

/// Request sent from CLI client to local daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum DaemonRequest {
    AwsCredentials {
        profile: String,
        caller: CallerContext,
    },
    GcpAccessToken {
        profile: String,
        caller: CallerContext,
    },
    Status,
    ClearCache,
}

/// Wire representation of short-lived AWS STS credentials over local IPC.
#[derive(Clone, Deserialize)]
pub struct WireAwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: SecretString,
    pub expiration: DateTime<Utc>,
}

impl WireAwsCredentials {
    pub fn from_core(creds: AwsCredentials) -> Self {
        Self {
            access_key_id: creds.access_key_id.clone(),
            secret_access_key: creds.secret_access_key.clone(),
            session_token: creds.session_token.clone(),
            expiration: creds.expiration,
        }
    }

    pub fn into_core(self) -> AwsCredentials {
        AwsCredentials {
            access_key_id: self.access_key_id,
            secret_access_key: self.secret_access_key,
            session_token: self.session_token,
            expiration: self.expiration,
        }
    }
}

impl Serialize for WireAwsCredentials {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        struct Helper<'a> {
            access_key_id: &'a str,
            secret_access_key: &'a str,
            session_token: &'a str,
            expiration: DateTime<Utc>,
        }
        Helper {
            access_key_id: &self.access_key_id,
            secret_access_key: self.secret_access_key.expose_secret(),
            session_token: self.session_token.expose_secret(),
            expiration: self.expiration,
        }
        .serialize(serializer)
    }
}

/// Wire representation of a short-lived GCP access token over local IPC.
#[derive(Clone, Deserialize)]
pub struct WireGcpAccessToken {
    pub access_token: SecretString,
    pub expires_at: DateTime<Utc>,
    pub impersonated_service_account: Option<String>,
    pub quota_project_id: Option<String>,
}

impl WireGcpAccessToken {
    pub fn from_core(token: GcpAccessToken) -> Self {
        Self {
            access_token: token.access_token.clone(),
            expires_at: token.expires_at,
            impersonated_service_account: token.impersonated_service_account.clone(),
            quota_project_id: token.quota_project_id.clone(),
        }
    }

    pub fn into_core(self) -> GcpAccessToken {
        GcpAccessToken {
            access_token: self.access_token,
            expires_at: self.expires_at,
            impersonated_service_account: self.impersonated_service_account,
            quota_project_id: self.quota_project_id,
        }
    }
}

impl Serialize for WireGcpAccessToken {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        struct Helper<'a> {
            access_token: &'a str,
            expires_at: DateTime<Utc>,
            impersonated_service_account: &'a Option<String>,
            quota_project_id: &'a Option<String>,
        }
        Helper {
            access_token: self.access_token.expose_secret(),
            expires_at: self.expires_at,
            impersonated_service_account: &self.impersonated_service_account,
            quota_project_id: &self.quota_project_id,
        }
        .serialize(serializer)
    }
}

/// Response returned from local daemon to CLI client.
#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum DaemonResponse {
    AwsCredentials(WireAwsCredentials),
    GcpAccessToken(WireGcpAccessToken),
    Status(BrokerStatus),
    Cleared,
    Error { message: String },
}

/// Handle a single IPC request against the shared broker.
pub async fn dispatch_request<R: OpRunner>(
    broker: &CredentialBroker<R>,
    request: DaemonRequest,
) -> DaemonResponse {
    match request {
        DaemonRequest::AwsCredentials { profile, caller } => {
            match broker.get_aws_credentials(&profile, &caller).await {
                Ok(creds) => DaemonResponse::AwsCredentials(WireAwsCredentials::from_core(creds)),
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::GcpAccessToken { profile, caller } => {
            match broker.get_gcp_access_token(&profile, &caller).await {
                Ok(tok) => DaemonResponse::GcpAccessToken(WireGcpAccessToken::from_core(tok)),
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::Status => DaemonResponse::Status(broker.status()),
        DaemonRequest::ClearCache => {
            broker.clear_cache();
            DaemonResponse::Cleared
        }
    }
}

async fn handle_stream<S, R>(stream: S, broker: Arc<CredentialBroker<R>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: OpRunner + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut line = String::new();

    match read_bounded_line(&mut reader, &mut line, MAX_IPC_LINE_BYTES).await {
        Ok(0) => return,
        Ok(_) => {}
        Err(err) => {
            let _ = write_response(
                &mut writer,
                &DaemonResponse::Error {
                    message: err.to_string(),
                },
            )
            .await;
            return;
        }
    }

    let response = match serde_json::from_str::<DaemonRequest>(line.trim()) {
        Ok(req) => dispatch_request(&broker, req).await,
        Err(err) => DaemonResponse::Error {
            message: format!("invalid IPC request JSON: {err}"),
        },
    };
    line.zeroize();
    let _ = write_response(&mut writer, &response).await;
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &DaemonResponse,
) -> Result<(), BrokerError> {
    let mut encoded = serde_json::to_string(resp)
        .map_err(|e| BrokerError::Io(format!("failed to serialize IPC response: {e}")))?;
    encoded.push('\n');
    let res = writer.write_all(encoded.as_bytes()).await;
    encoded.zeroize();
    res?;
    writer.flush().await?;
    Ok(())
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> Result<usize, BrokerError> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let to_take = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };
        if total + to_take > max_bytes {
            return Err(BrokerError::Io(format!(
                "IPC message exceeded maximum length ({max_bytes} bytes)"
            )));
        }
        let chunk = std::str::from_utf8(&available[..to_take])
            .map_err(|_| BrokerError::Io("IPC message is not valid UTF-8".to_owned()))?;
        buf.push_str(chunk);
        reader.consume(to_take);
        total += to_take;
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

async fn send_over_stream<S>(
    stream: S,
    request: &DaemonRequest,
) -> Result<DaemonResponse, BrokerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut encoded = serde_json::to_string(request)
        .map_err(|e| BrokerError::Io(format!("failed to serialize IPC request: {e}")))?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;

    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    let n = read_bounded_line(&mut reader, &mut line, MAX_IPC_LINE_BYTES).await?;
    if n == 0 {
        return Err(BrokerError::Io("daemon closed IPC connection".to_owned()));
    }
    let parsed = serde_json::from_str::<DaemonResponse>(line.trim())
        .map_err(|e| BrokerError::Io(format!("failed to parse daemon IPC response: {e}")));
    line.zeroize();
    parsed
}

/// Attempt to send a request to a running local daemon.
///
/// Returns `Ok(None)` when the daemon is not running so CLI callers can cleanly
/// fall back to on-demand mode.
pub async fn try_request(
    endpoint: &IpcEndpoint,
    request: &DaemonRequest,
) -> Result<Option<DaemonResponse>, BrokerError> {
    #[cfg(unix)]
    {
        let IpcEndpoint::UnixSocket(path) = endpoint;
        match tokio::net::UnixStream::connect(path).await {
            Ok(stream) => send_over_stream(stream, request).await.map(Some),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(BrokerError::Io(format!(
                "failed to connect to daemon socket '{}': {err}",
                path.display()
            ))),
        }
    }

    #[cfg(windows)]
    {
        let IpcEndpoint::NamedPipe(name) = endpoint;
        match tokio::net::windows::named_pipe::ClientOptions::new().open(name) {
            Ok(client) => send_over_stream(client, request).await.map(Some),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(BrokerError::Io(format!(
                "failed to connect to daemon pipe '{name}': {err}"
            ))),
        }
    }
}

/// Run the local IPC daemon until interrupted (Ctrl-C / SIGTERM).
pub async fn serve_daemon<R: OpRunner + 'static>(
    broker: CredentialBroker<R>,
    endpoint: &IpcEndpoint,
) -> Result<(), BrokerError> {
    let broker = Arc::new(broker);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let IpcEndpoint::UnixSocket(path) = endpoint;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;

        let expected_uid = current_euid();
        let cleanup_path = path.clone();

        let accept_loop = async {
            loop {
                let (stream, _) = listener.accept().await?;
                #[cfg(target_os = "linux")]
                {
                    match stream.peer_cred() {
                        Ok(cred) if cred.uid() == expected_uid => {}
                        _ => {
                            // Drop unauthorized connection immediately.
                            continue;
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                let _ = expected_uid;

                let b = Arc::clone(&broker);
                tokio::spawn(async move {
                    handle_stream(stream, b).await;
                });
            }
            #[allow(unreachable_code)]
            Ok::<(), BrokerError>(())
        };

        tokio::select! {
            res = accept_loop => {
                let _ = std::fs::remove_file(&cleanup_path);
                res
            }
            _ = shutdown_signal() => {
                let _ = std::fs::remove_file(&cleanup_path);
                Ok(())
            }
        }
    }

    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;
        let IpcEndpoint::NamedPipe(name) = endpoint;

        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(name)?;

        let accept_loop = async {
            loop {
                server.connect().await?;
                let connected = server;
                server = ServerOptions::new()
                    .first_pipe_instance(false)
                    .reject_remote_clients(true)
                    .create(name)?;
                let b = Arc::clone(&broker);
                tokio::spawn(async move {
                    handle_stream(connected, b).await;
                });
            }
            #[allow(unreachable_code)]
            Ok::<(), BrokerError>(())
        };

        tokio::select! {
            res = accept_loop => res,
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    }
}

#[cfg(unix)]
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    match sigterm.as_mut() {
        Some(term) => {
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
        }
        None => {
            let _ = ctrl_c.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_reason_cloud_core::OpRef;
    use op_reason_cloud_core::op_runner::BoxFuture;

    struct DummyOpRunner;

    impl OpRunner for DummyOpRunner {
        fn read_secret<'a>(
            &'a self,
            _op_ref: &'a OpRef,
            _reason: &'a str,
        ) -> BoxFuture<'a, Result<SecretString, BrokerError>> {
            Box::pin(async { Err(BrokerError::OpRunner("not used".to_owned())) })
        }

        fn write_secret<'a>(
            &'a self,
            _op_ref: &'a OpRef,
            _value: &'a SecretString,
            _reason: &'a str,
        ) -> BoxFuture<'a, Result<(), BrokerError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_ipc_round_trip_and_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("run").join("broker.sock");
        let endpoint = IpcEndpoint::UnixSocket(sock_path.clone());
        let broker = CredentialBroker::new(Config::default(), DummyOpRunner).unwrap();

        let server_ep = endpoint.clone();
        let server_task = tokio::spawn(async move {
            let _ = serve_daemon(broker, &server_ep).await;
        });

        // Wait briefly for the socket to appear (bounded timeout prevents hangs).
        let mut ready = false;
        for _ in 0..50 {
            if sock_path.exists() {
                ready = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(ready, "daemon socket did not appear in time");

        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "socket permissions must be 0600");

        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            try_request(&endpoint, &DaemonRequest::Status),
        )
        .await
        .unwrap()
        .unwrap()
        .expect("daemon should respond");

        match resp {
            DaemonResponse::Status(st) => {
                assert_eq!(st.cached_per_call_entries, 0);
                assert_eq!(st.active_aws_login_sessions, 0);
            }
            _ => panic!("expected Status response"),
        }

        server_task.abort();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn named_pipe_ipc_round_trip() {
        let pipe_name = format!(r"\\.\pipe\op-reason-cloud-test-{}", std::process::id());
        let endpoint = IpcEndpoint::NamedPipe(pipe_name);
        let broker = CredentialBroker::new(Config::default(), DummyOpRunner).unwrap();

        let server_ep = endpoint.clone();
        let server_task = tokio::spawn(async move {
            let _ = serve_daemon(broker, &server_ep).await;
        });

        let mut resp = None;
        for _ in 0..50 {
            match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                try_request(&endpoint, &DaemonRequest::Status),
            )
            .await
            .unwrap()
            {
                Ok(Some(r)) => {
                    resp = Some(r);
                    break;
                }
                Ok(None) => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Err(err) => panic!("unexpected IPC error while waiting for pipe: {err}"),
            }
        }

        match resp.expect("daemon named pipe did not respond in time") {
            DaemonResponse::Status(st) => {
                assert_eq!(st.cached_per_call_entries, 0);
                assert_eq!(st.active_aws_login_sessions, 0);
            }
            _ => panic!("expected Status response"),
        }

        server_task.abort();
    }
}
