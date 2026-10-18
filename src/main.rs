use anyhow::{bail, Context};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use axum_server::tls_rustls::RustlsConfig;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, FromRow, PgPool};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use tower_http::services::ServeDir;
use uuid::Uuid;
mod friends;
mod messaging;
mod workspace;

#[derive(Clone)]
struct App {
    db: PgPool,
    origin: Arc<String>,
    attempts: Arc<Mutex<HashMap<std::net::IpAddr, (Instant, u32)>>>,
    hashing: Arc<Semaphore>,
    dummy_hash: Arc<String>,
    events: tokio::sync::broadcast::Sender<Vec<Uuid>>,
    sockets: Arc<Semaphore>,
}
#[derive(Debug)]
struct Failure(StatusCode);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(serde_json::json!({"error": self.0.canonical_reason().unwrap_or("Error")})),
        )
            .into_response()
    }
}
impl From<sqlx::Error> for Failure {
    fn from(_error: sqlx::Error) -> Self {
        // SQL errors can include ciphertext, credentials or operational metadata.
        tracing::error!("database operation failed");
        Self(StatusCode::INTERNAL_SERVER_ERROR)
    }
}
type Result<T> = std::result::Result<T, Failure>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    username: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    username: String,
    password: String,
}
#[derive(Serialize, FromRow)]
struct User {
    id: Uuid,
    username: String,
    is_admin: bool,
}
#[derive(FromRow)]
struct LoginUser {
    id: Uuid,
    password_hash: String,
}

fn token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}
fn valid_username(username: &str) -> bool {
    (3..=32).contains(&username.len())
        && username
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
fn valid_credentials(username: &str, password: &str) -> bool {
    valid_username(username) && (12..=128).contains(&password.len())
}
fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| anyhow::anyhow!("password hashing failed"))?
        .to_string())
}
fn limit(app: &App, ip: std::net::IpAddr) -> Result<()> {
    let mut map = app
        .attempts
        .lock()
        .map_err(|_| Failure(StatusCode::SERVICE_UNAVAILABLE))?;
    let now = Instant::now();
    map.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
    if !map.contains_key(&ip) && map.len() >= 10_000 {
        return Err(Failure(StatusCode::SERVICE_UNAVAILABLE));
    }
    let entry = map.entry(ip).or_insert((now, 0));
    if entry.1 >= 10 {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS));
    }
    entry.1 += 1;
    Ok(())
}
async fn secure(State(app): State<App>, request: axum::extract::Request, next: Next) -> Response {
    // Reject cross-origin writes, including login. No CORS is enabled.
    if !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) {
        let received = request
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok());
        if received != Some(app.origin.as_str()) {
            tracing::warn!(
                "rejected write to {}: Origin {:?} does not match PUBLIC_ORIGIN {:?}",
                request.uri().path(),
                received,
                app.origin.as_str()
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "Forbidden", "reason": "origin"})),
            )
                .into_response();
        }
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        ("strict-transport-security", "max-age=31536000"),
        ("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
        ("cache-control", "no-store"),
    ] { headers.insert(name, HeaderValue::from_static(value)); }
    response
}
async fn current(app: &App, headers: &HeaderMap) -> Result<User> {
    let cookies = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw = cookies
        .split(';')
        .filter_map(|c| c.trim().strip_prefix("__Host-session="))
        .next()
        .ok_or(Failure(StatusCode::UNAUTHORIZED))?;
    if raw.len() != 43 {
        return Err(Failure(StatusCode::UNAUTHORIZED));
    }
    sqlx::query_as::<_, User>("SELECT u.id, u.username, u.is_admin FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND s.expires_at>now()")
        .bind(digest(raw)).fetch_optional(&app.db).await?.ok_or(Failure(StatusCode::UNAUTHORIZED))
}
// One lock order for messaging, friendship/membership changes and session revocation.
// Authentication is rechecked inside this transaction, not only before waiting.
async fn authorized<'a>(
    app: &'a App,
    headers: &HeaderMap,
) -> Result<(sqlx::Transaction<'a, sqlx::Postgres>, User)> {
    let raw = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .find_map(|c| c.trim().strip_prefix("__Host-session="))
        .ok_or(Failure(StatusCode::UNAUTHORIZED))?;
    if raw.len() != 43
        || URL_SAFE_NO_PAD
            .decode(raw)
            .map(|b| b.len() != 32 || URL_SAFE_NO_PAD.encode(&b) != raw)
            .unwrap_or(true)
    {
        return Err(Failure(StatusCode::UNAUTHORIZED));
    }
    // Reject unauthenticated traffic without joining the global lock queue.
    current(app, headers).await?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(706318421)")
        .execute(&mut *tx)
        .await?;
    let user = sqlx::query_as::<_, User>("SELECT u.id,u.username,u.is_admin FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND s.expires_at>clock_timestamp()")
        .bind(digest(raw)).fetch_optional(&mut *tx).await?.ok_or(Failure(StatusCode::UNAUTHORIZED))?;
    Ok((tx, user))
}
async fn session(app: &App, user: Uuid, verified_hash: &str) -> Result<Response> {
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(706318421)")
        .execute(&mut *tx)
        .await?;
    // Argon2 runs outside this lock. A concurrent password reset invalidates
    // the previously verified hash before any new session can be persisted.
    let stored: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id=$1")
        .bind(user)
        .fetch_optional(&mut *tx)
        .await?;
    if stored.as_deref() != Some(verified_hash) {
        return Err(Failure(StatusCode::UNAUTHORIZED));
    }
    let raw = token();
    sqlx::query("INSERT INTO sessions(token_hash,id,user_id,expires_at) VALUES($1,$2,$3,now()+interval '7 days')")
        .bind(digest(&raw)).bind(Uuid::new_v4()).bind(user).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "__Host-session={raw}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=604800"
        ))
        .map_err(|_| Failure(StatusCode::INTERNAL_SERVER_ERROR))?,
    );
    Ok(response)
}
async fn register(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(input): Json<Registration>,
) -> Result<Response> {
    limit(&app, peer.ip())?;
    if !valid_credentials(&input.username, &input.password) {
        return Err(Failure(StatusCode::BAD_REQUEST));
    }
    let permit = app
        .hashing
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure(StatusCode::SERVICE_UNAVAILABLE))?;
    let hashed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        hash_password(&input.password)
    })
    .await
    .map_err(|_| Failure(StatusCode::INTERNAL_SERVER_ERROR))?
    .map_err(|_| Failure(StatusCode::INTERNAL_SERVER_ERROR))?;
    let mut tx = app.db.begin().await?;
    let id = Uuid::new_v4();
    let created = sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,$3)")
        .bind(id)
        .bind(input.username)
        .bind(&hashed)
        .execute(&mut *tx)
        .await;
    match created {
        Ok(_) => (),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(Failure(StatusCode::CONFLICT))
        }
        Err(e) => return Err(e.into()),
    }
    tx.commit().await?;
    session(&app, id, &hashed).await
}
async fn login(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(input): Json<Credentials>,
) -> Result<Response> {
    limit(&app, peer.ip())?;
    if !valid_credentials(&input.username, &input.password) {
        return Err(Failure(StatusCode::UNAUTHORIZED));
    }
    let user =
        sqlx::query_as::<_, LoginUser>("SELECT id,password_hash FROM users WHERE username=$1")
            .bind(input.username)
            .fetch_optional(&app.db)
            .await?;
    let encoded = user
        .as_ref()
        .map(|u| u.password_hash.clone())
        .unwrap_or_else(|| app.dummy_hash.as_ref().clone());
    let permit = app
        .hashing
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure(StatusCode::SERVICE_UNAVAILABLE))?;
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        PasswordHash::new(&encoded)
            .map(|hash| {
                Argon2::default()
                    .verify_password(input.password.as_bytes(), &hash)
                    .is_ok()
            })
            .unwrap_or(false)
    })
    .await
    .map_err(|_| Failure(StatusCode::INTERNAL_SERVER_ERROR))?;
    match user {
        Some(user) if verified => session(&app, user.id, &user.password_hash).await,
        _ => Err(Failure(StatusCode::UNAUTHORIZED)),
    }
}
async fn me(State(app): State<App>, headers: HeaderMap) -> Result<Json<User>> {
    Ok(Json(current(&app, &headers).await?))
}
async fn logout(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    let (mut tx, _user) = authorized(&app, &headers).await?;
    let raw = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .find_map(|c| c.trim().strip_prefix("__Host-session="))
        .ok_or(Failure(StatusCode::UNAUTHORIZED))?;
    sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
        .bind(digest(raw))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
    );
    Ok(response)
}
async fn revoke(State(app): State<App>, headers: HeaderMap) -> Result<StatusCode> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn health(State(app): State<App>) -> Result<StatusCode> {
    sqlx::query("SELECT 1").execute(&app.db).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn blocked(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    current(&app, &headers).await?;
    Ok((StatusCode::NOT_IMPLEMENTED, Json(serde_json::json!({"error":"Encrypted chat awaits verified MLS integration; plaintext messaging is disabled."}))).into_response())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("TLS provider initialization failed"))?;
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let db = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&std::env::var("DATABASE_URL").context("DATABASE_URL required")?)
        .await?;
    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    match command.as_str() {
        "migrate" => {
            sqlx::migrate!("./migrations").run(&db).await?;
            return Ok(());
        }
        "invite" => {
            let raw = token();
            sqlx::query("INSERT INTO invitations(token_hash,expires_at) VALUES($1,now()+interval '24 hours')").bind(digest(&raw)).execute(&db).await?;
            println!("{raw}");
            return Ok(());
        }
        "bootstrap-admin" => {
            // No password argument or environment variable: read from an attached terminal.
            use std::io::{self, Write};
            print!("Admin username: ");
            io::stdout().flush()?;
            let mut username = String::new();
            io::stdin().read_line(&mut username)?;
            let password = rpassword::prompt_password("Admin password (hidden): ")?;
            let username = username.trim();
            let password = password.trim_end_matches(['\r', '\n']);
            if !valid_credentials(username, password) {
                bail!("Username: 3–32 lowercase letters/digits/underscore; password: 12–128 bytes");
            }
            let hashed = hash_password(password)?;
            let mut tx = db.begin().await?;
            sqlx::query("LOCK TABLE users IN EXCLUSIVE MODE")
                .execute(&mut *tx)
                .await?;
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE is_admin)")
                    .fetch_one(&mut *tx)
                    .await?;
            if exists {
                bail!("Administrator already exists");
            }
            sqlx::query(
                "INSERT INTO users(id,username,password_hash,is_admin) VALUES($1,$2,$3,true)",
            )
            .bind(Uuid::new_v4())
            .bind(username)
            .bind(hashed)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            println!("Administrator created.");
            return Ok(());
        }
        "reset-admin-password" => {
            use std::io::{self, Write};
            print!("Existing admin username: ");
            io::stdout().flush()?;
            let mut username = String::new();
            io::stdin().read_line(&mut username)?;
            let password = rpassword::prompt_password("New password (hidden): ")?;
            let confirmation = rpassword::prompt_password("Confirm new password: ")?;
            if password != confirmation {
                bail!("Passwords do not match");
            }
            let username = username.trim();
            if !valid_credentials(username, &password) {
                bail!("Username: 3–32 lowercase letters/digits/underscore; password: 12–128 bytes");
            }
            let hashed = hash_password(&password)?;
            let mut tx = db.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(706318421)")
                .execute(&mut *tx)
                .await?;
            let id: Option<Uuid> = sqlx::query_scalar("UPDATE users SET password_hash=$2 WHERE username=$1 AND is_admin=true RETURNING id")
                .bind(username).bind(hashed).fetch_optional(&mut *tx).await?;
            let id = id.context("No administrator with that username; no account was changed")?;
            sqlx::query("DELETE FROM sessions WHERE user_id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            println!("Admin password updated. Existing sessions revoked.");
            return Ok(());
        }
        "serve" => (),
        _ => bail!("Expected serve, migrate, invite, bootstrap-admin, or reset-admin-password"),
    }
    let origin = std::env::var("PUBLIC_ORIGIN")
        .context("PUBLIC_ORIGIN required")?
        .trim()
        .to_string();
    if !origin.starts_with("https://") || origin.ends_with('/') || origin.contains(['"', '\'', ' '])
    {
        bail!("PUBLIC_ORIGIN must be an HTTPS origin without quotes or trailing slash");
    }
    tracing::warn!("serving with PUBLIC_ORIGIN {origin}");
    let tls = RustlsConfig::from_pem_file("/tls/fullchain.pem", "/tls/privkey.pem").await?;
    #[cfg(unix)]
    {
        let config = tls.clone();
        tokio::spawn(async move {
            let Ok(mut signal) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                return;
            };
            while signal.recv().await.is_some() {
                match config
                    .reload_from_pem_file("/tls/fullchain.pem", "/tls/privkey.pem")
                    .await
                {
                    Ok(()) => tracing::info!("TLS certificate reloaded"),
                    Err(_) => tracing::error!("TLS reload failed; existing certificate retained"),
                }
            }
        });
    }
    let cleanup = db.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(3600));
        loop {
            timer.tick().await;
            if sqlx::query("DELETE FROM sessions WHERE expires_at<=now()")
                .execute(&cleanup)
                .await
                .is_err()
            {
                tracing::error!("Session cleanup failed");
            }
            // Message ciphertext is retained for 14 days so any signed-in device
            // can catch up, then deleted. MLS commit/init events are kept so group
            // state can still be reconstructed; only application text expires.
            match sqlx::query("DELETE FROM crypto_events WHERE kind='application' AND created_at < now() - interval '14 days'").execute(&cleanup).await {
                Ok(done) if done.rows_affected() > 0 => {
                    tracing::info!("Purged {} expired message events", done.rows_affected())
                }
                Ok(_) => (),
                Err(_) => tracing::error!("Message retention cleanup failed"),
            }
        }
    });
    let (events, _) = tokio::sync::broadcast::channel(128);
    let app = App {
        db,
        origin: Arc::new(origin),
        attempts: Arc::new(Mutex::new(HashMap::new())),
        hashing: Arc::new(Semaphore::new(4)),
        dummy_hash: Arc::new(hash_password(&token())?),
        events,
        sockets: Arc::new(Semaphore::new(256)),
    };
    let router = Router::new()
        .route("/api/health", get(health))
        .route("/api/register", post(register))
        .route("/api/login", post(login))
        .route("/api/me", get(me))
        .route("/api/logout", post(logout))
        .route("/api/sessions/revoke-all", post(revoke))
        .route("/api/messages", get(blocked).post(blocked))
        .merge(workspace::routes())
        .merge(friends::routes())
        .merge(messaging::routes())
        .fallback_service(ServeDir::new("/app/web"))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(app.clone(), secure))
        .with_state(app);
    let handle = axum_server::Handle::new();
    let shutdown = handle.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            if let Ok(mut term) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                tokio::select! { _ = tokio::signal::ctrl_c() => (), _ = term.recv() => () }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        shutdown.graceful_shutdown(Some(Duration::from_secs(10)));
    });
    axum_server::bind_rustls("0.0.0.0:8443".parse()?, tls)
        .handle(handle)
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials() {
        assert!(valid_credentials("test_user", "long-password-123"));
        assert!(!valid_credentials("../user", "long-password-123"));
        assert!(!valid_credentials("user", "short"));
    }
    #[test]
    fn tokens() {
        let a = token();
        let b = token();
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
        assert_ne!(digest(&a), digest(&b));
    }
    #[test]
    fn passwords() {
        let encoded = hash_password("long-password-123").unwrap();
        let hash = PasswordHash::new(&encoded).unwrap();
        assert!(Argon2::default()
            .verify_password(b"long-password-123", &hash)
            .is_ok());
        assert!(Argon2::default()
            .verify_password(b"incorrect", &hash)
            .is_err());
    }
}
