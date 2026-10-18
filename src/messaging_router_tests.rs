//! Explicit, opt-in PostgreSQL integration suite. Never uses DATABASE_URL.
//! Run on a build host: cargo test postgres_router_contracts -- --ignored --nocapture
//! TEST_DATABASE_URL must name a dedicated test database whose role can create schemas.
//! Each run migrates a unique schema and drops only that schema, including on assertion panic.
//! Loopback HTTP exercises Axum extraction, routing, body limits and Origin middleware;
//! it is not a TLS/browser test and opaque fixture bytes are not valid MLS messages.
use super::{routes, BUNDLE, STANDARD};
use crate::{blocked, digest, friends, logout, revoke, secure, token, workspace, App};
use axum::{
    extract::DefaultBodyLimit,
    middleware,
    routing::{get, post},
    Router,
};
use base64::Engine;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Semaphore,
};
use uuid::Uuid;

const ORIGIN: &str = "https://router-test.invalid";

#[derive(Clone)]
struct Actor {
    id: Uuid,
    device: Uuid,
    cookie: String,
    key: String,
}

struct Reply {
    status: u16,
    headers: String,
    body: Value,
}

struct Harness {
    db: PgPool,
    address: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    a: Actor,
    b: Actor,
    outsider: Actor,
}

impl Harness {
    async fn start(db: PgPool) -> Self {
        // Seed before spawning: a setup panic must not leave a detached server
        // holding pool connections open during schema cleanup.
        let a = Self::actor(&db, 1).await;
        let b = Self::actor(&db, 2).await;
        let outsider = Self::actor(&db, 3).await;
        let (events, _) = tokio::sync::broadcast::channel(128);
        let app = App {
            db: db.clone(),
            origin: Arc::new(ORIGIN.into()),
            attempts: Arc::new(Mutex::new(HashMap::new())),
            hashing: Arc::new(Semaphore::new(4)),
            // Tests seed sessions, not passwords; login/register are outside this suite.
            dummy_hash: Arc::new(String::new()),
            events,
            sockets: Arc::new(Semaphore::new(256)),
        };
        let router = Router::new()
            .route("/api/messages", get(blocked).post(blocked))
            .route("/api/logout", post(logout))
            .route("/api/sessions/revoke-all", post(revoke))
            .merge(workspace::routes())
            .merge(friends::routes())
            .merge(routes())
            .layer(DefaultBodyLimit::max(4096))
            .layer(middleware::from_fn_with_state(app.clone(), secure))
            .with_state(app);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Self {
            db,
            address,
            server,
            a,
            b,
            outsider,
        }
    }

    async fn actor(db: &PgPool, key_byte: u8) -> Actor {
        let id = Uuid::new_v4();
        let raw = token();
        sqlx::query(
            "INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only-not-a-password')",
        )
        .bind(id)
        .bind(format!("t_{}", &id.simple().to_string()[..28]))
        .execute(db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO sessions(token_hash,id,user_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 day')")
            .bind(digest(&raw)).bind(Uuid::new_v4()).bind(id).execute(db).await.unwrap();
        Actor {
            id,
            device: Uuid::new_v4(),
            cookie: format!("__Host-session={raw}"),
            key: STANDARD.encode([key_byte; 32]),
        }
    }

    async fn raw(
        &self,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        origin: Option<&str>,
        body: &str,
    ) -> Reply {
        let mut stream = tokio::net::TcpStream::connect(self.address).await.unwrap();
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: router-test.invalid\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", body.len());
        if let Some(cookie) = cookie {
            request.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        if let Some(origin) = origin {
            request.push_str(&format!("Origin: {origin}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(15),
            stream.take((BUNDLE * 2) as u64).read_to_end(&mut bytes),
        )
        .await
        .expect("HTTP request timed out")
        .unwrap();
        let split = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP headers");
        let headers = String::from_utf8(bytes[..split].to_vec()).unwrap();
        let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        let encoded = &bytes[split + 4..];
        let decoded = if headers
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            let mut rest = encoded;
            let mut out = Vec::new();
            loop {
                let end = rest
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .expect("chunk length");
                let length = std::str::from_utf8(&rest[..end])
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap();
                let n = usize::from_str_radix(length, 16).unwrap();
                rest = &rest[end + 2..];
                if n == 0 {
                    break;
                }
                assert!(rest.len() >= n + 2, "truncated HTTP chunk");
                out.extend_from_slice(&rest[..n]);
                assert_eq!(&rest[n..n + 2], b"\r\n");
                rest = &rest[n + 2..];
            }
            out
        } else {
            encoded.to_vec()
        };
        // Axum's malformed JSON/body-limit rejections are text, not JSON.
        let body = if decoded.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&decoded)
                .unwrap_or_else(|_| Value::String(String::from_utf8(decoded).unwrap()))
        };
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn call(
        &self,
        actor: &Actor,
        method: &str,
        path: &str,
        body: Value,
        expected: u16,
    ) -> Value {
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let reply = self
            .raw(method, path, Some(&actor.cookie), Some(ORIGIN), &body)
            .await;
        assert_eq!(reply.status, expected, "{method} {path}: {}", reply.body);
        assert!(reply
            .headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store"));
        reply.body
    }

    async fn register(&self, actor: &Actor) {
        let body = json!({"device_id":actor.device,"signature_key":actor.key});
        assert_eq!(
            self.call(actor, "POST", "/api/crypto/device", body.clone(), 200)
                .await,
            body
        );
        assert_eq!(
            self.call(actor, "POST", "/api/crypto/device", body.clone(), 200)
                .await,
            body
        );
        assert_eq!(
            self.call(actor, "GET", "/api/crypto/device", Value::Null, 200)
                .await,
            body
        );
    }

    async fn package(&self, actor: &Actor, n: u8) -> Value {
        let id = Uuid::new_v4();
        let expires: i64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM clock_timestamp()+interval '1 day')::bigint",
        )
        .fetch_one(&self.db)
        .await
        .unwrap();
        let body = json!({"device_id":actor.device,"packages":[{"id":id,"bytes":STANDARD.encode([n; 5000]),"reference":STANDARD.encode(id.as_bytes()),"expires_at":expires}]});
        self.call(actor, "POST", "/api/crypto/packages", body.clone(), 204)
            .await;
        self.call(actor, "POST", "/api/crypto/packages", body.clone(), 204)
            .await;
        body
    }

    async fn group(&self, actors: &[&Actor], direct: bool) -> Uuid {
        let id = Uuid::new_v4();
        let owner = actors[0].id;
        sqlx::query("INSERT INTO conversations(id,title,owner_id,creator_id) VALUES($1,'router-test',$2,$2)")
            .bind(id).bind(owner).execute(&self.db).await.unwrap();
        for actor in actors {
            sqlx::query("INSERT INTO members(conversation_id,user_id) VALUES($1,$2)")
                .bind(id)
                .bind(actor.id)
                .execute(&self.db)
                .await
                .unwrap();
        }
        if direct {
            let (low, high) = if actors[0].id < actors[1].id {
                (actors[0].id, actors[1].id)
            } else {
                (actors[1].id, actors[0].id)
            };
            sqlx::query("INSERT INTO friendships(user_low,user_high,requester_id,status) VALUES($1,$2,$1,'accepted') ON CONFLICT(user_low,user_high) DO UPDATE SET status='accepted'")
                .bind(low).bind(high).execute(&self.db).await.unwrap();
            sqlx::query("UPDATE conversations SET direct_low=$2,direct_high=$3 WHERE id=$1")
                .bind(id)
                .bind(low)
                .bind(high)
                .execute(&self.db)
                .await
                .unwrap();
        }
        id
    }

    async fn snapshot(&self, actor: &Actor, id: Uuid) -> Value {
        self.call(
            actor,
            "GET",
            &format!("/api/conversations/{id}/crypto"),
            Value::Null,
            200,
        )
        .await
    }

    async fn prepare(&self, actor: &Actor, id: Uuid, op: Uuid, expected: u16) -> Value {
        self.call(
            actor,
            "POST",
            &format!("/api/conversations/{id}/crypto/prepare"),
            json!({"device_id":actor.device,"operation_id":op}),
            expected,
        )
        .await
    }

    fn submission(actor: &Actor, prepared: &Value, op: Uuid, kind: &str) -> Value {
        let h = &prepared["snapshot"];
        let roster: Vec<Value> = h["desired"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let mut leaf = p.clone();
                leaf["leaf_index"] = json!(i);
                leaf
            })
            .collect();
        let packages: Vec<Value> = prepared["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["package_id"].clone())
            .collect();
        json!({"device_id":actor.device,"operation_id":op,"expected_cursor":h["cursor"],"expected_epoch":h["epoch"],"roster_version":h["roster_version"],"kind":kind,"bytes":STANDARD.encode(b"opaque test transport bytes"),"roster":roster,"packages":packages,"welcome":STANDARD.encode(b"opaque Welcome fixture")})
    }

    async fn submit(&self, actor: &Actor, id: Uuid, body: Value, expected: u16) -> Value {
        self.call(
            actor,
            "POST",
            &format!("/api/conversations/{id}/crypto/events"),
            body,
            expected,
        )
        .await
    }

    fn application(actor: &Actor, h: &Value) -> Value {
        json!({"device_id":actor.device,"operation_id":Uuid::new_v4(),"expected_cursor":h["cursor"],"expected_epoch":h["epoch"],"roster_version":h["roster_version"],"kind":"application","bytes":STANDARD.encode(b"opaque application fixture"),"roster":h["roster"]})
    }

    async fn writes(&self, actor: &Actor) -> i32 {
        sqlx::query_scalar("SELECT writes FROM crypto_write_limits WHERE account_id=$1")
            .bind(actor.id)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn auth_and_validation(h: &Harness) {
    let id = h.group(&[&h.a, &h.b], false).await;
    let root = format!("/api/conversations/{id}/crypto");
    for path in [
        "/api/crypto/device".to_string(),
        "/api/crypto/packages".to_string(),
        root.clone(),
        format!("{root}/events"),
        format!("{root}/welcome?device_id={}", h.a.device),
        format!("{root}/operations/{}", Uuid::new_v4()),
    ] {
        assert_eq!(
            h.raw("GET", &path, None, None, "").await.status,
            401,
            "{path}"
        );
        assert_eq!(
            h.raw("GET", &path, Some("__Host-session=invalid"), None, "")
                .await
                .status,
            401
        );
    }
    for (path, body) in [
        (
            "/api/crypto/device".to_string(),
            json!({"device_id":h.a.device,"signature_key":h.a.key}),
        ),
        (
            "/api/crypto/packages".to_string(),
            json!({"device_id":h.a.device,"packages":[{"id":Uuid::new_v4(),"bytes":"YQ==","reference":"YQ==","expires_at":0}]}),
        ),
        (
            format!("{root}/prepare"),
            json!({"device_id":h.a.device,"operation_id":Uuid::new_v4()}),
        ),
        (
            format!("{root}/events"),
            json!({"device_id":h.a.device,"operation_id":Uuid::new_v4(),"expected_cursor":0,"expected_epoch":0,"roster_version":1,"kind":"application","bytes":"YQ==","roster":[]}),
        ),
    ] {
        for origin in [
            None,
            Some("https://evil.invalid"),
            Some("null"),
            Some("https://router-test.invalid/"),
        ] {
            let reply = h
                .raw("POST", &path, Some(&h.a.cookie), origin, &body.to_string())
                .await;
            assert_eq!(reply.status, 403);
            assert_eq!(reply.body["reason"], "origin");
        }
        assert_eq!(
            h.raw("POST", &path, None, Some(ORIGIN), &body.to_string())
                .await
                .status,
            401
        );
    }
    h.call(&h.outsider, "GET", &root, Value::Null, 404).await;
    assert_eq!(h.snapshot(&h.a, id).await["status"], "missing_devices");
    h.register(&h.a).await;
    h.register(&h.b).await;
    h.register(&h.outsider).await;
    let before = h.writes(&h.a).await;
    h.register(&h.a).await;
    assert_eq!(
        h.writes(&h.a).await,
        before,
        "device retry must not charge budget"
    );
    h.call(
        &h.a,
        "POST",
        "/api/crypto/device",
        json!({"device_id":Uuid::new_v4(),"signature_key":h.a.key}),
        409,
    )
    .await;
    h.call(
        &h.a,
        "POST",
        "/api/crypto/device",
        json!({"device_id":h.a.device,"signature_key":"YQ=="}),
        400,
    )
    .await;
    h.call(
        &h.a,
        "POST",
        "/api/crypto/device",
        json!({"device_id":h.a.device,"signature_key":h.a.key,"plaintext":"forbidden"}),
        422,
    )
    .await;
    assert_eq!(
        h.raw(
            "POST",
            "/api/crypto/device",
            Some(&h.a.cookie),
            Some(ORIGIN),
            "{"
        )
        .await
        .status,
        400
    );
    h.call(
        &h.a,
        "POST",
        "/api/crypto/device",
        json!({"device_id":h.a.device,"signature_key":"x".repeat(5000)}),
        413,
    )
    .await;
    h.call(&h.a, "POST", "/api/crypto/packages", json!({"device_id":h.b.device,"packages":[{"id":Uuid::new_v4(),"bytes":"YQ==","reference":"YQ==","expires_at":0}]}), 403).await;
    assert_eq!(
        h.raw(
            "POST",
            "/api/crypto/packages",
            Some(&h.a.cookie),
            Some(ORIGIN),
            &json!({"padding":"x".repeat(BUNDLE)}).to_string()
        )
        .await
        .status,
        413
    );
    h.call(&h.a, "GET", "/api/capabilities", Value::Null, 200)
        .await;
    assert_eq!(
        h.call(&h.a, "GET", "/api/capabilities", Value::Null, 200)
            .await["messaging"],
        false
    );
    h.call(
        &h.a,
        "POST",
        "/api/messages",
        json!({"plaintext":"no fallback"}),
        501,
    )
    .await;
    for suffix in ["?after=-1", "?limit=0", "?limit=101", "?unexpected=1"] {
        h.call(
            &h.a,
            "GET",
            &format!("{root}/events{suffix}"),
            Value::Null,
            400,
        )
        .await;
    }
    // A validly encoded but expired session must not authorize any crypto handler.
    sqlx::query(
        "UPDATE sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE user_id=$1",
    )
    .bind(h.outsider.id)
    .execute(&h.db)
    .await
    .unwrap();
    h.call(&h.outsider, "GET", "/api/crypto/device", Value::Null, 401)
        .await;
    sqlx::query(
        "UPDATE sessions SET expires_at=clock_timestamp()+interval '1 day' WHERE user_id=$1",
    )
    .bind(h.outsider.id)
    .execute(&h.db)
    .await
    .unwrap();
}

async fn retries_receipts_and_policy(h: &Harness) {
    let pa = h.package(&h.a, 1).await;
    let pb = h.package(&h.b, 2).await;
    let before = h.writes(&h.a).await;
    h.call(&h.a, "POST", "/api/crypto/packages", pa.clone(), 204)
        .await;
    assert_eq!(h.writes(&h.a).await, before);
    let mut changed = pa.clone();
    changed["packages"][0]["bytes"] = json!("YQ==");
    h.call(&h.a, "POST", "/api/crypto/packages", changed, 409)
        .await;
    let id = h.group(&[&h.a, &h.b], true).await;
    let op = Uuid::new_v4();
    let prepared = h.prepare(&h.a, id, op, 200).await;
    assert_eq!(prepared["packages"].as_array().unwrap().len(), 2);
    let before = h.writes(&h.a).await;
    assert_eq!(h.prepare(&h.a, id, op, 200).await, prepared);
    assert_eq!(h.writes(&h.a).await, before);
    h.prepare(&h.b, id, op, 409).await;
    h.prepare(&h.b, id, Uuid::new_v4(), 409).await;
    for actor in [&h.a, &h.b] {
        assert!(h
            .call(actor, "GET", "/api/crypto/packages", Value::Null, 200)
            .await["packages"]
            .as_array()
            .unwrap()
            .is_empty());
    }
    // Exact upload retry acknowledges a burned package but never makes it reusable.
    h.call(&h.a, "POST", "/api/crypto/packages", pa, 204).await;
    h.call(&h.b, "POST", "/api/crypto/packages", pb, 204).await;
    assert!(h
        .call(&h.a, "GET", "/api/crypto/packages", Value::Null, 200)
        .await["packages"]
        .as_array()
        .unwrap()
        .is_empty());
    let init = Harness::submission(&h.a, &prepared, op, "init");
    let mut bad = init.clone();
    bad["welcome"] = Value::Null;
    h.submit(&h.a, id, bad, 409).await;
    let mut bad = init.clone();
    bad["packages"] = json!([]);
    h.submit(&h.a, id, bad, 409).await;
    let mut bad = init.clone();
    bad["roster"][1]["leaf_index"] = bad["roster"][0]["leaf_index"].clone();
    h.submit(&h.a, id, bad, 400).await;
    let accepted = h.submit(&h.a, id, init.clone(), 200).await;
    assert_eq!(accepted["cursor"], 1);
    assert_eq!(accepted["epoch"], 1);
    let before = h.writes(&h.a).await;
    assert_eq!(h.submit(&h.a, id, init.clone(), 200).await, accepted);
    assert_eq!(h.writes(&h.a).await, before);
    let receipt_path = format!("/api/conversations/{id}/crypto/operations/{op}");
    assert_eq!(
        h.call(&h.a, "GET", &receipt_path, Value::Null, 200).await,
        accepted
    );
    h.call(&h.b, "GET", &receipt_path, Value::Null, 404).await;
    h.call(&h.outsider, "GET", &receipt_path, Value::Null, 404)
        .await;
    h.call(
        &h.a,
        "GET",
        &format!(
            "/api/conversations/{id}/crypto/operations/{}",
            Uuid::new_v4()
        ),
        Value::Null,
        404,
    )
    .await;
    let mut changed = init.clone();
    changed["bytes"] = json!("YQ==");
    h.submit(&h.a, id, changed, 409).await;
    let mut changed = init.clone();
    changed["roster"].as_array_mut().unwrap().reverse();
    h.submit(&h.a, id, changed, 409).await;
    h.submit(&h.b, id, init.clone(), 403).await; // Cannot impersonate the registered device.
    let welcome_path = format!(
        "/api/conversations/{id}/crypto/welcome?device_id={}",
        h.b.device
    );
    let welcome = h.call(&h.b, "GET", &welcome_path, Value::Null, 200).await;
    assert_eq!(welcome["cursor"], 1);
    assert_eq!(welcome["epoch"], 1);
    assert_eq!(welcome["roster"], accepted["roster"]);
    assert_eq!(welcome["bytes"], init["welcome"]);
    assert_eq!(
        h.call(
            &h.a,
            "GET",
            &format!(
                "/api/conversations/{id}/crypto/welcome?device_id={}",
                h.a.device
            ),
            Value::Null,
            200
        )
        .await,
        Value::Null
    );
    h.call(&h.a, "GET", &welcome_path, Value::Null, 403).await;
    h.call(&h.outsider, "GET", &welcome_path, Value::Null, 404)
        .await;
    let snapshot = h.snapshot(&h.a, id).await;
    let app = Harness::application(&h.a, &snapshot);
    let second = h.submit(&h.a, id, app.clone(), 200).await;
    assert_eq!(second["cursor"], 2);
    assert_eq!(second["epoch"], 1);
    assert_eq!(
        h.submit(&h.a, id, init.clone(), 200).await,
        accepted,
        "retry survives a newer head"
    );
    let mut stale = app.clone();
    stale["operation_id"] = json!(Uuid::new_v4());
    h.submit(&h.a, id, stale, 409).await;
    let page = h
        .call(
            &h.b,
            "GET",
            &format!("/api/conversations/{id}/crypto/events?after=0&limit=1"),
            Value::Null,
            200,
        )
        .await;
    assert_eq!(page["events"], json!([accepted.clone()]));
    assert_eq!(page["head"]["cursor"], 2);
    let page = h
        .call(
            &h.b,
            "GET",
            &format!("/api/conversations/{id}/crypto/events?after=1"),
            Value::Null,
            200,
        )
        .await;
    assert_eq!(page["events"], json!([second]));
    let current = h.snapshot(&h.a, id).await;
    let mut oversized = Harness::application(&h.a, &current);
    oversized["bytes"] = json!(STANDARD.encode(vec![0u8; 32772]));
    h.submit(&h.a, id, oversized, 413).await;
    let mut malformed = Harness::application(&h.a, &current);
    malformed["bytes"] = json!("YQ");
    h.submit(&h.a, id, malformed, 400).await;
    let mut malformed = Harness::application(&h.a, &current);
    malformed["plaintext"] = json!("never persisted");
    h.submit(&h.a, id, malformed, 422).await;
    assert_eq!(
        h.snapshot(&h.a, id).await["cursor"],
        current["cursor"],
        "rejected events leave head unchanged"
    );
    h.call(
        &h.a,
        "POST",
        &format!("/api/conversations/{id}/leave"),
        Value::Null,
        400,
    )
    .await;
    assert_eq!(
        h.snapshot(&h.a, id).await["status"],
        "ok",
        "DM leave rolls back"
    );
    h.call(
        &h.b,
        "POST",
        &format!("/api/friends/{}/block", h.a.id),
        Value::Null,
        204,
    )
    .await;
    assert_eq!(h.snapshot(&h.a, id).await["status"], "blocked");
    h.submit(
        &h.a,
        id,
        Harness::application(&h.a, &h.snapshot(&h.a, id).await),
        403,
    )
    .await;
    h.prepare(&h.a, id, Uuid::new_v4(), 403).await;
    assert_eq!(
        h.submit(&h.a, id, init.clone(), 200).await,
        accepted,
        "accepted retry survives a block"
    );
    assert_eq!(
        h.call(&h.a, "GET", &receipt_path, Value::Null, 200).await,
        accepted
    );
    h.call(
        &h.b,
        "POST",
        &format!("/api/friends/{}/unblock", h.a.id),
        Value::Null,
        204,
    )
    .await;
    h.call(
        &h.b,
        "POST",
        &format!("/api/friends/{}/remove", h.a.id),
        Value::Null,
        204,
    )
    .await;
    assert_eq!(h.snapshot(&h.a, id).await["status"], "not_friends");
    h.submit(
        &h.a,
        id,
        Harness::application(&h.a, &h.snapshot(&h.a, id).await),
        403,
    )
    .await;
    assert_eq!(
        h.submit(&h.a, id, init, 200).await,
        accepted,
        "accepted retry survives friendship removal"
    );
}

async fn burns_and_bootstrap_race(h: &Harness) {
    h.package(&h.a, 4).await;
    h.package(&h.b, 5).await;
    let id = h.group(&[&h.a, &h.b], false).await;
    let oa = Uuid::new_v4();
    let ob = Uuid::new_v4();
    let path = format!("/api/conversations/{id}/crypto/prepare");
    let ba = json!({"device_id":h.a.device,"operation_id":oa}).to_string();
    let bb = json!({"device_id":h.b.device,"operation_id":ob}).to_string();
    let (ra, rb) = tokio::join!(
        h.raw("POST", &path, Some(&h.a.cookie), Some(ORIGIN), &ba),
        h.raw("POST", &path, Some(&h.b.cookie), Some(ORIGIN), &bb)
    );
    assert!(
        matches!((ra.status, rb.status), (200, 409) | (409, 200)),
        "only one preparation wins: {} {}",
        ra.status,
        rb.status
    );
    let (winner, op, prepared) = if ra.status == 200 {
        (&h.a, oa, ra.body)
    } else {
        (&h.b, ob, rb.body)
    };
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM crypto_preparations WHERE conversation_id=$1")
            .bind(id)
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert_eq!(count, 1);
    let init = Harness::submission(winner, &prepared, op, "init");
    let path = format!("/api/conversations/{id}/crypto/events");
    let body = init.to_string();
    let (one, two) = tokio::join!(
        h.raw("POST", &path, Some(&winner.cookie), Some(ORIGIN), &body),
        h.raw("POST", &path, Some(&winner.cookie), Some(ORIGIN), &body)
    );
    assert_eq!((one.status, two.status), (200, 200));
    assert_eq!(one.body, two.body);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM crypto_events WHERE conversation_id=$1")
            .bind(id)
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert_eq!(count, 1);
    let stale = h.prepare(&h.b, id, Uuid::new_v4(), 200).await;
    assert_eq!(stale["snapshot"]["initialized"], true);
    assert_eq!(stale["packages"], json!([]));
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM crypto_preparations WHERE conversation_id=$1")
            .bind(id)
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert_eq!(
        count, 1,
        "stale initialization creates no preparation lease"
    );
    h.package(&h.a, 6).await;
    h.package(&h.b, 7).await;
    let abandoned = h.group(&[&h.a, &h.b], false).await;
    let op = Uuid::new_v4();
    let prepared = h.prepare(&h.a, abandoned, op, 200).await;
    sqlx::query("UPDATE crypto_preparations SET expires_at=clock_timestamp()-interval '1 second' WHERE conversation_id=$1")
        .bind(abandoned).execute(&h.db).await.unwrap();
    h.prepare(&h.a, abandoned, op, 409).await;
    h.submit(
        &h.a,
        abandoned,
        Harness::submission(&h.a, &prepared, op, "init"),
        409,
    )
    .await;
    h.prepare(&h.b, abandoned, Uuid::new_v4(), 409).await; // Burned packages are not recycled.
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM crypto_preparations WHERE conversation_id=$1")
            .bind(abandoned)
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert_eq!(count, 1, "failed preparation rolls back");
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM crypto_packages WHERE conversation_id=$1 AND burned",
    )
    .bind(abandoned)
    .fetch_one(&h.db)
    .await
    .unwrap();
    assert_eq!(count, 2);
    h.package(&h.a, 8).await;
    h.package(&h.b, 9).await;
    let replacement = h.prepare(&h.b, abandoned, Uuid::new_v4(), 200).await;
    for p in replacement["packages"].as_array().unwrap() {
        assert!(!prepared["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|old| old["package_id"] == p["package_id"]));
    }
}

async fn leave_reconciliation_and_races(h: &Harness) {
    h.package(&h.a, 10).await;
    h.package(&h.b, 11).await;
    let id = h.group(&[&h.a, &h.b], false).await;
    let op = Uuid::new_v4();
    let prepared = h.prepare(&h.a, id, op, 200).await;
    let init = Harness::submission(&h.a, &prepared, op, "init");
    let accepted = h.submit(&h.a, id, init.clone(), 200).await;
    let app = Harness::application(&h.a, &h.snapshot(&h.a, id).await);
    let send_path = format!("/api/conversations/{id}/crypto/events");
    let leave_path = format!("/api/conversations/{id}/leave");
    let body = app.to_string();
    let (send, leave) = tokio::join!(
        h.raw("POST", &send_path, Some(&h.a.cookie), Some(ORIGIN), &body),
        h.raw("POST", &leave_path, Some(&h.b.cookie), Some(ORIGIN), "")
    );
    assert_eq!(leave.status, 204);
    assert!(
        matches!(send.status, 200 | 409),
        "send-before-leave accepts; leave-before-send conflicts: {}",
        send.status
    );
    let snapshot = h.snapshot(&h.a, id).await;
    assert_eq!(snapshot["status"], "reconciliation_required");
    assert_eq!(snapshot["roster_version"], 2);
    assert_eq!(snapshot["desired"].as_array().unwrap().len(), 1);
    h.submit(&h.a, id, Harness::application(&h.a, &snapshot), 400)
        .await; // Old roster contains the removed member.
    h.submit(&h.b, id, app, 404).await;
    for suffix in [
        String::new(),
        "/events".into(),
        format!("/operations/{op}"),
        format!("/welcome?device_id={}", h.b.device),
    ] {
        h.call(
            &h.b,
            "GET",
            &format!("/api/conversations/{id}/crypto{suffix}"),
            Value::Null,
            404,
        )
        .await;
    }
    assert_eq!(
        h.submit(&h.a, id, init, 200).await,
        accepted,
        "remaining-member retry survives roster change"
    );
    let op = Uuid::new_v4();
    let prepared = h.prepare(&h.a, id, op, 200).await;
    assert!(
        prepared["packages"].as_array().unwrap().is_empty(),
        "removal reuses retained leaf"
    );
    let mut commit = Harness::submission(&h.a, &prepared, op, "commit");
    // Preserve the original surviving leaf index, not the helper's enumerated index.
    commit["roster"] = json!(snapshot["roster"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["account_id"] == json!(h.a.id))
        .cloned()
        .collect::<Vec<_>>());
    commit["welcome"] = Value::Null;
    let mut moved = commit.clone();
    moved["roster"][0]["leaf_index"] =
        json!((commit["roster"][0]["leaf_index"].as_u64().unwrap() + 1) % 32);
    h.submit(&h.a, id, moved, 400).await;
    let removal = h.submit(&h.a, id, commit, 200).await;
    assert_eq!(removal["epoch"], 2);
    assert_eq!(h.snapshot(&h.a, id).await["status"], "ok");
    h.submit(
        &h.a,
        id,
        Harness::application(&h.a, &h.snapshot(&h.a, id).await),
        200,
    )
    .await;
    h.call(&h.a, "POST", &leave_path, Value::Null, 204).await;
    h.call(
        &h.a,
        "GET",
        &format!("/api/conversations/{id}/crypto"),
        Value::Null,
        404,
    )
    .await;
    let archived: bool = sqlx::query_scalar("SELECT archived FROM conversations WHERE id=$1")
        .bind(id)
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert!(archived);
    let retained: i64 =
        sqlx::query_scalar("SELECT count(*) FROM crypto_events WHERE conversation_id=$1")
            .bind(id)
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert!(retained >= 3, "leave retains ciphertext records");

    // Leaving after prepare invalidates the lease without recycling its packages,
    // and an owner leave transfers metadata ownership to the remaining member.
    h.package(&h.a, 14).await;
    h.package(&h.b, 15).await;
    let pending = h.group(&[&h.a, &h.b], false).await;
    let pending_op = Uuid::new_v4();
    let prepared = h.prepare(&h.a, pending, pending_op, 200).await;
    h.call(
        &h.a,
        "POST",
        &format!("/api/conversations/{pending}/leave"),
        Value::Null,
        204,
    )
    .await;
    let owner: Option<Uuid> = sqlx::query_scalar("SELECT owner_id FROM conversations WHERE id=$1")
        .bind(pending)
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(owner, Some(h.b.id));
    h.submit(
        &h.a,
        pending,
        Harness::submission(&h.a, &prepared, pending_op, "init"),
        404,
    )
    .await;
    h.prepare(&h.b, pending, pending_op, 409).await;
    let burned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM crypto_packages WHERE conversation_id=$1 AND burned",
    )
    .bind(pending)
    .fetch_one(&h.db)
    .await
    .unwrap();
    assert_eq!(burned, 2);

    // Race a group-policy block against a fresh send; either serialization is legal.
    h.package(&h.a, 12).await;
    h.package(&h.b, 13).await;
    let id = h.group(&[&h.a, &h.b], false).await;
    let op = Uuid::new_v4();
    let prepared = h.prepare(&h.a, id, op, 200).await;
    h.submit(
        &h.a,
        id,
        Harness::submission(&h.a, &prepared, op, "init"),
        200,
    )
    .await;
    let app = Harness::application(&h.a, &h.snapshot(&h.a, id).await);
    let body = app.to_string();
    let send_path = format!("/api/conversations/{id}/crypto/events");
    let block_path = format!("/api/friends/{}/block", h.a.id);
    let (send, block) = tokio::join!(
        h.raw("POST", &send_path, Some(&h.a.cookie), Some(ORIGIN), &body),
        h.raw("POST", &block_path, Some(&h.b.cookie), Some(ORIGIN), "")
    );
    assert_eq!(block.status, 204);
    assert!(matches!(send.status, 200 | 403));
    assert_eq!(h.snapshot(&h.a, id).await["status"], "blocked");
    h.submit(
        &h.a,
        id,
        Harness::application(&h.a, &h.snapshot(&h.a, id).await),
        403,
    )
    .await;
    let cursor: i64 = sqlx::query_scalar("SELECT crypto_cursor FROM conversations WHERE id=$1")
        .bind(id)
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(cursor, if send.status == 200 { 2 } else { 1 });
    h.call(
        &h.b,
        "POST",
        &format!("/api/friends/{}/unblock", h.a.id),
        Value::Null,
        204,
    )
    .await;
    // Revocation uses the real endpoint; subsequent crypto writes must be denied.
    h.call(
        &h.outsider,
        "POST",
        "/api/sessions/revoke-all",
        Value::Null,
        204,
    )
    .await;
    h.call(&h.outsider, "GET", "/api/crypto/device", Value::Null, 401)
        .await;
}

async fn populated_migration_upgrade(pool: &PgPool) {
    // A separate transaction-scoped schema models populated 0001..0003 without
    // touching applied migration checksums or the router fixture schema.
    let schema = format!("upgrade_test_{}", Uuid::new_v4().simple());
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(&format!("SET LOCAL search_path TO {schema}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    for migration in [
        include_str!("../migrations/0001_foundation.sql"),
        include_str!("../migrations/0002_workspace.sql"),
        include_str!("../migrations/0003_friends.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&mut *tx).await.unwrap();
    }
    let account = Uuid::new_v4();
    let owned = Uuid::new_v4();
    let legacy = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash) VALUES($1,'upgrade_fixture','test-only')",
    )
    .bind(account)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO conversations(id,title,owner_id) VALUES($1,'historical owner',$3),($2,'unknown creator',NULL)")
        .bind(owned).bind(legacy).bind(account).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO members(conversation_id,user_id) VALUES($1,$3),($2,$3)")
        .bind(owned)
        .bind(legacy)
        .bind(account)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql(include_str!("../migrations/0004_encrypted_messaging.sql"))
        .execute(&mut *tx)
        .await
        .unwrap();
    let rows: Vec<(Uuid, Option<Uuid>, i64, i64, i64, i64, String, bool)> = sqlx::query_as(
        "SELECT id,creator_id,crypto_cursor,crypto_epoch,roster_version,applied_version,crypto_roster,archived FROM conversations ORDER BY id")
        .fetch_all(&mut *tx).await.unwrap();
    assert_eq!(rows.len(), 2);
    for (id, creator, cursor, epoch, version, applied, roster, archived) in rows {
        assert_eq!(creator, if id == owned { Some(account) } else { None });
        assert_eq!((cursor, epoch, version, applied), (0, 0, 1, 0));
        assert_eq!(roster, "[]");
        assert!(!archived);
    }
    let members: i64 = sqlx::query_scalar("SELECT count(*) FROM members")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(members, 2, "upgrade preserves memberships");
    tx.rollback().await.unwrap(); // Removes the upgrade schema and all fixture data.
}

#[tokio::test]
#[ignore = "requires dedicated TEST_DATABASE_URL; creates and drops an isolated migrated schema"]
async fn postgres_router_contracts() {
    assert_eq!(std::env::var("TEST_MESSAGING_DISPOSABLE").as_deref(), Ok("1"),
        "Set TEST_MESSAGING_DISPOSABLE=1 only for a disposable test database; production is forbidden");
    let url = std::env::var("TEST_DATABASE_URL").expect(
        "TEST_DATABASE_URL must name a dedicated test database; DATABASE_URL is never used",
    );
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let schema = format!("messaging_test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await
        .unwrap();
    let search_path = format!("SET search_path TO {schema}");
    // after_connect applies to every connection, including connections opened by racing requests.
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(move |connection, _| {
            let statement = search_path.clone();
            Box::pin(async move {
                sqlx::query(&statement).execute(connection).await?;
                Ok(())
            })
        })
        .connect(&url)
        .await;
    let pool = match pool {
        Ok(pool) => pool,
        Err(error) => {
            sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
                .execute(&admin)
                .await
                .unwrap();
            panic!("isolated test pool failed: {error}");
        }
    };
    let test_pool = pool.clone();
    // A local task catches assertion panics without requiring SQLx migration
    // futures to be Send. Cleanup still runs after the task has unwound.
    let outcome = tokio::task::LocalSet::new()
        .run_until(async move {
            tokio::task::spawn_local(async move {
                populated_migration_upgrade(&test_pool).await;
                sqlx::migrate!("./migrations")
                    .run(&test_pool)
                    .await
                    .unwrap();
                let h = Harness::start(test_pool).await;
                auth_and_validation(&h).await;
                retries_receipts_and_policy(&h).await;
                burns_and_bootstrap_race(&h).await;
                leave_reconciliation_and_races(&h).await;
            })
            .await
        })
        .await;
    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    if let Err(error) = outcome {
        if error.is_panic() {
            std::panic::resume_unwind(error.into_panic());
        }
        panic!("router test task failed: {error}");
    }
}
