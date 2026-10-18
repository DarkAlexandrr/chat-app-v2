//! Opaque encrypted transport, not an MLS verifier. Public metadata is policy checked;
//! clients MUST validate signatures, transcripts, packages and Welcome messages.
use super::*;
use axum::extract::{Path, Query};
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use std::collections::HashSet;
type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;
const ITEM: usize = 128 * 1024;
const BUNDLE: usize = 4 * 1024 * 1024;

pub fn routes() -> Router<App> {
    Router::new()
        .route("/api/crypto/device", get(device).post(register_device))
        .route(
            "/api/crypto/packages",
            get(inventory)
                .post(upload)
                .layer(DefaultBodyLimit::max(BUNDLE)),
        )
        .route("/api/conversations/{id}/crypto", get(snapshot))
        .route("/api/conversations/{id}/crypto/prepare", post(prepare))
        .route(
            "/api/conversations/{id}/crypto/events",
            get(events)
                .post(submit)
                .layer(DefaultBodyLimit::max(BUNDLE)),
        )
        .route("/api/conversations/{id}/crypto/welcome", get(welcome))
        .route(
            "/api/conversations/{id}/crypto/operations/{op}",
            get(receipt),
        )
}
// Durable per-account budget, independent of login's IP limiter. Retries/reads
// do not consume budget. Lifetime quotas bound ciphertext retention on disk.
async fn write_budget(tx: &mut Tx<'_>, account: Uuid) -> Result<()> {
    let allowed = sqlx::query_scalar::<_, i32>("INSERT INTO crypto_write_limits(account_id,window_started,writes) VALUES($1,clock_timestamp(),1) ON CONFLICT(account_id) DO UPDATE SET window_started=CASE WHEN crypto_write_limits.window_started<=clock_timestamp()-interval '1 minute' THEN clock_timestamp() ELSE crypto_write_limits.window_started END,writes=CASE WHEN crypto_write_limits.window_started<=clock_timestamp()-interval '1 minute' THEN 1 ELSE crypto_write_limits.writes+1 END WHERE crypto_write_limits.window_started<=clock_timestamp()-interval '1 minute' OR crypto_write_limits.writes<120 RETURNING writes")
        .bind(account).fetch_optional(&mut **tx).await?;
    if allowed.is_none() {
        return Err(fail(StatusCode::TOO_MANY_REQUESTS));
    }
    Ok(())
}
fn fail(code: StatusCode) -> Failure {
    Failure(code)
}
fn decode(s: &str, max: usize) -> Result<Vec<u8>> {
    if s.len() > max.div_ceil(3) * 4 {
        return Err(fail(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let bytes = STANDARD
        .decode(s)
        .map_err(|_| fail(StatusCode::BAD_REQUEST))?;
    if bytes.is_empty() || bytes.len() > max || STANDARD.encode(&bytes) != s {
        return Err(fail(StatusCode::BAD_REQUEST));
    }
    Ok(bytes)
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Participant {
    account_id: Uuid,
    device_id: Uuid,
    signature_key: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Leaf {
    account_id: Uuid,
    device_id: Uuid,
    signature_key: String,
    leaf_index: u32,
}
#[derive(Serialize, FromRow)]
struct Device {
    device_id: Uuid,
    #[serde(skip)]
    signature_key: Vec<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    device_id: Uuid,
    signature_key: String,
}
async fn device(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let d = sqlx::query_as::<_, Device>(
        "SELECT device_id,signature_key FROM crypto_devices WHERE account_id=$1",
    )
    .bind(user.id)
    .fetch_optional(&mut *tx)
    .await?;
    Ok(Json(d.map(|d| serde_json::json!({"device_id":d.device_id,"signature_key":STANDARD.encode(d.signature_key)})).unwrap_or(serde_json::Value::Null)))
}
async fn own_device(tx: &mut Tx<'_>, account: Uuid, device: Uuid) -> Result<()> {
    let yes: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM crypto_devices WHERE account_id=$1 AND device_id=$2)",
    )
    .bind(account)
    .bind(device)
    .fetch_one(&mut **tx)
    .await?;
    if !yes {
        return Err(fail(StatusCode::FORBIDDEN));
    }
    Ok(())
}
async fn register_device(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Registration>,
) -> Result<Json<serde_json::Value>> {
    let key = decode(&input.signature_key, 32)?;
    if key.len() != 32 {
        return Err(fail(StatusCode::BAD_REQUEST));
    }
    let (mut tx, user) = authorized(&app, &headers).await?;
    if let Some(d) = sqlx::query_as::<_, Device>(
        "SELECT device_id,signature_key FROM crypto_devices WHERE account_id=$1",
    )
    .bind(user.id)
    .fetch_optional(&mut *tx)
    .await?
    {
        if d.device_id != input.device_id || d.signature_key != key {
            return Err(fail(StatusCode::CONFLICT));
        }
    } else {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM crypto_devices WHERE device_id=$1)")
                .bind(input.device_id)
                .fetch_one(&mut *tx)
                .await?;
        if exists {
            return Err(fail(StatusCode::CONFLICT));
        }
        write_budget(&mut tx, user.id).await?;
        sqlx::query(
            "INSERT INTO crypto_devices(account_id,device_id,signature_key) VALUES($1,$2,$3)",
        )
        .bind(user.id)
        .bind(input.device_id)
        .bind(key)
        .execute(&mut *tx)
        .await?;
    }
    let affected = sqlx::query_scalar::<_, Uuid>("SELECT DISTINCT user_id FROM members WHERE conversation_id IN (SELECT conversation_id FROM members WHERE user_id=$1)").bind(user.id).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    workspace::notify(&app, affected);
    Ok(Json(
        serde_json::json!({"device_id":input.device_id,"signature_key":input.signature_key}),
    ))
}
#[derive(Serialize, FromRow)]
struct InventoryItem {
    id: Uuid,
    expires_at: i64,
}
async fn inventory(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let packages: Vec<InventoryItem> = sqlx::query_as("SELECT id,extract(epoch FROM expires_at)::bigint AS expires_at FROM crypto_packages WHERE account_id=$1 AND NOT burned AND expires_at>clock_timestamp() ORDER BY expires_at,id LIMIT 16")
        .bind(user.id).fetch_all(&mut *tx).await?;
    Ok(Json(serde_json::json!({"packages":packages})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageInput {
    id: Uuid,
    bytes: String,
    reference: String,
    expires_at: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    device_id: Uuid,
    packages: Vec<PackageInput>,
}
#[derive(FromRow)]
struct PackageRow {
    id: Uuid,
    account_id: Uuid,
    device_id: Uuid,
    bytes: Vec<u8>,
    reference: Vec<u8>,
    expires_at: DateTime<Utc>,
}
async fn upload(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Upload>,
) -> Result<StatusCode> {
    if input.packages.is_empty() || input.packages.len() > 16 {
        return Err(fail(StatusCode::BAD_REQUEST));
    }
    let (mut tx, user) = authorized(&app, &headers).await?;
    own_device(&mut tx, user.id, input.device_id).await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    let mut seen = HashSet::new();
    let mut charged = false;
    for p in input.packages {
        if !seen.insert(p.id) {
            return Err(fail(StatusCode::BAD_REQUEST));
        }
        let bytes = decode(&p.bytes, ITEM)?;
        let reference = decode(&p.reference, 128)?;
        let expires =
            DateTime::from_timestamp(p.expires_at, 0).ok_or(fail(StatusCode::BAD_REQUEST))?;
        if let Some(old) = sqlx::query_as::<_, PackageRow>("SELECT id,account_id,device_id,bytes,reference,expires_at FROM crypto_packages WHERE id=$1").bind(p.id).fetch_optional(&mut *tx).await? {
            if old.account_id != user.id || old.device_id != input.device_id || old.bytes != bytes || old.reference != reference || old.expires_at != expires { return Err(fail(StatusCode::CONFLICT)); }
            continue;
        }
        if !charged {
            write_budget(&mut tx, user.id).await?;
            charged = true;
        }
        let total: i64 =
            sqlx::query_scalar("SELECT count(*) FROM crypto_packages WHERE account_id=$1")
                .bind(user.id)
                .fetch_one(&mut *tx)
                .await?;
        if total >= 4096 {
            return Err(fail(StatusCode::TOO_MANY_REQUESTS));
        }
        if expires <= now || expires > now + chrono::Duration::days(30) {
            return Err(fail(StatusCode::BAD_REQUEST));
        }
        let duplicate: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM crypto_packages WHERE reference=$1)")
                .bind(&reference)
                .fetch_one(&mut *tx)
                .await?;
        if duplicate {
            return Err(fail(StatusCode::CONFLICT));
        }
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM crypto_packages WHERE device_id=$1 AND NOT burned AND expires_at>clock_timestamp()").bind(input.device_id).fetch_one(&mut *tx).await?;
        if count >= 16 {
            return Err(fail(StatusCode::CONFLICT));
        }
        sqlx::query("INSERT INTO crypto_packages(id,account_id,device_id,bytes,reference,expires_at) VALUES($1,$2,$3,$4,$5,$6)").bind(p.id).bind(user.id).bind(input.device_id).bind(bytes).bind(reference).bind(expires).execute(&mut *tx).await?;
    }
    let mut affected: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT user_id FROM members WHERE conversation_id IN (SELECT conversation_id FROM members WHERE user_id=$1)").bind(user.id).fetch_all(&mut *tx).await?;
    affected.push(user.id);
    tx.commit().await?;
    workspace::notify(&app, affected);
    Ok(StatusCode::NO_CONTENT)
}
#[derive(FromRow)]
struct Head {
    crypto_cursor: i64,
    crypto_epoch: i64,
    roster_version: i64,
    applied_version: i64,
    crypto_roster: String,
    direct_low: Option<Uuid>,
    direct_high: Option<Uuid>,
}
#[derive(Clone, Serialize)]
struct Snapshot {
    group_id: String,
    cursor: i64,
    epoch: i64,
    roster_version: i64,
    applied_version: i64,
    initialized: bool,
    desired: Vec<Participant>,
    roster: Vec<Leaf>,
    ready: bool,
    status: String,
}
fn parse_roster(s: &str) -> Result<Vec<Leaf>> {
    serde_json::from_str(s).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR))
}
async fn head(tx: &mut Tx<'_>, id: Uuid, account: Uuid) -> Result<Snapshot> {
    let h = sqlx::query_as::<_, Head>("SELECT crypto_cursor,crypto_epoch,roster_version,applied_version,crypto_roster,direct_low,direct_high FROM conversations WHERE id=$1 AND NOT archived AND EXISTS(SELECT 1 FROM members WHERE conversation_id=$1 AND user_id=$2) FOR UPDATE")
        .bind(id).bind(account).fetch_optional(&mut **tx).await?.ok_or(fail(StatusCode::NOT_FOUND))?;
    let members: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM members WHERE conversation_id=$1 ORDER BY user_id")
            .bind(id)
            .fetch_all(&mut **tx)
            .await?;
    let devices: Vec<(Uuid, Uuid, Vec<u8>)> = sqlx::query_as("SELECT d.account_id,d.device_id,d.signature_key FROM crypto_devices d JOIN members m ON m.user_id=d.account_id WHERE m.conversation_id=$1 ORDER BY d.account_id").bind(id).fetch_all(&mut **tx).await?;
    let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM blocks WHERE blocker_id=ANY($1::uuid[]) AND blocked_id=ANY($1::uuid[]))").bind(&members).fetch_one(&mut **tx).await?;
    let friends: bool = if let (Some(a), Some(b)) = (h.direct_low, h.direct_high) {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM friendships WHERE user_low=$1 AND user_high=$2 AND status='accepted')").bind(a).bind(b).fetch_one(&mut **tx).await?
    } else {
        true
    };
    let missing = devices.len() != members.len();
    let status = if blocked {
        "blocked"
    } else if !friends {
        "not_friends"
    } else if missing {
        "missing_devices"
    } else if h.crypto_epoch == 0 {
        "uninitialized"
    } else if h.applied_version != h.roster_version {
        "reconciliation_required"
    } else {
        "ok"
    };
    Ok(Snapshot {
        group_id: id.to_string(),
        cursor: h.crypto_cursor,
        epoch: h.crypto_epoch,
        roster_version: h.roster_version,
        applied_version: h.applied_version,
        initialized: h.crypto_epoch > 0,
        desired: devices
            .into_iter()
            .map(|(account_id, device_id, key)| Participant {
                account_id,
                device_id,
                signature_key: STANDARD.encode(key),
            })
            .collect(),
        roster: parse_roster(&h.crypto_roster)?,
        ready: !blocked && friends && !missing,
        status: status.into(),
    })
}
async fn snapshot(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Snapshot>> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    Ok(Json(head(&mut tx, id, user.id).await?))
}
fn policy(h: &Snapshot) -> Result<()> {
    if !h.ready {
        return Err(fail(
            if h.status == "blocked" || h.status == "not_friends" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::CONFLICT
            },
        ));
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    device_id: Uuid,
    operation_id: Uuid,
}
#[derive(Serialize)]
struct Reserved {
    account_id: Uuid,
    device_id: Uuid,
    signature_key: String,
    package_id: Uuid,
    bytes: String,
    reference: String,
}
#[derive(Serialize)]
struct Prepared {
    snapshot: Snapshot,
    packages: Vec<Reserved>,
    expires_at: i64,
}
#[derive(FromRow)]
struct Attempt {
    account_id: Uuid,
    device_id: Uuid,
    roster_version: i64,
    expires_at: DateTime<Utc>,
    completed: bool,
}
async fn attempt(tx: &mut Tx<'_>, id: Uuid, op: Uuid) -> Result<Option<Attempt>> {
    Ok(sqlx::query_as("SELECT account_id,device_id,roster_version,expires_at,completed FROM crypto_preparations WHERE conversation_id=$1 AND operation_id=$2").bind(id).bind(op).fetch_optional(&mut **tx).await?)
}
async fn reserved(tx: &mut Tx<'_>, id: Uuid, op: Uuid) -> Result<Vec<PackageRow>> {
    Ok(sqlx::query_as("SELECT id,account_id,device_id,bytes,reference,expires_at FROM crypto_packages WHERE conversation_id=$1 AND operation_id=$2 ORDER BY account_id").bind(id).bind(op).fetch_all(&mut **tx).await?)
}
async fn prepare(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Prepare>,
) -> Result<Json<Prepared>> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let h = head(&mut tx, id, user.id).await?;
    own_device(&mut tx, user.id, input.device_id).await?;
    policy(&h)?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    let expires;
    if let Some(a) = attempt(&mut tx, id, input.operation_id).await? {
        if a.account_id != user.id
            || a.device_id != input.device_id
            || a.completed
            || a.expires_at <= now
            || a.roster_version != h.roster_version
        {
            return Err(fail(StatusCode::CONFLICT));
        }
        expires = a.expires_at;
    } else {
        let used: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM crypto_events WHERE conversation_id=$1 AND operation_id=$2)").bind(id).bind(input.operation_id).fetch_one(&mut *tx).await?;
        if used {
            return Err(fail(StatusCode::CONFLICT));
        }
        // A peer may have initialized while this client was preparing. Return
        // the current head without reserving packages or blocking future commits.
        if h.initialized && h.applied_version == h.roster_version {
            tx.commit().await?;
            return Ok(Json(Prepared {
                snapshot: h,
                packages: Vec::new(),
                expires_at: now.timestamp(),
            }));
        }
        let busy: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM crypto_preparations WHERE conversation_id=$1 AND NOT completed AND expires_at>clock_timestamp() AND roster_version=$2)").bind(id).bind(h.roster_version).fetch_one(&mut *tx).await?;
        if busy {
            return Err(fail(StatusCode::CONFLICT));
        }
        write_budget(&mut tx, user.id).await?;
        let total: i64 =
            sqlx::query_scalar("SELECT count(*) FROM crypto_preparations WHERE account_id=$1")
                .bind(user.id)
                .fetch_one(&mut *tx)
                .await?;
        if total >= 4096 {
            return Err(fail(StatusCode::TOO_MANY_REQUESTS));
        }
        expires = now + chrono::Duration::minutes(5);
        sqlx::query("INSERT INTO crypto_preparations(conversation_id,operation_id,account_id,device_id,roster_version,expires_at) VALUES($1,$2,$3,$4,$5,$6)").bind(id).bind(input.operation_id).bind(user.id).bind(input.device_id).bind(h.roster_version).bind(expires).execute(&mut *tx).await?;
        for p in &h.desired {
            // Removal-only commits reuse retained leaves and need no key packages.
            if h.initialized
                && h.roster.iter().any(|l| {
                    l.account_id == p.account_id
                        && l.device_id == p.device_id
                        && l.signature_key == p.signature_key
                })
            {
                continue;
            }
            let kp: Option<Uuid> = sqlx::query_scalar("SELECT id FROM crypto_packages WHERE device_id=$1 AND NOT burned AND expires_at>$2 ORDER BY expires_at,id LIMIT 1 FOR UPDATE").bind(p.device_id).bind(expires).fetch_optional(&mut *tx).await?;
            let kp = kp.ok_or(fail(StatusCode::CONFLICT))?;
            sqlx::query("UPDATE crypto_packages SET burned=true,conversation_id=$2,operation_id=$3 WHERE id=$1").bind(kp).bind(id).bind(input.operation_id).execute(&mut *tx).await?;
        }
    }
    let rows = reserved(&mut tx, id, input.operation_id).await?;
    let packages = rows
        .into_iter()
        .map(|r| {
            let p = h
                .desired
                .iter()
                .find(|p| p.device_id == r.device_id)
                .ok_or(fail(StatusCode::CONFLICT))?;
            Ok(Reserved {
                account_id: r.account_id,
                device_id: r.device_id,
                signature_key: p.signature_key.clone(),
                package_id: r.id,
                bytes: STANDARD.encode(r.bytes),
                reference: STANDARD.encode(r.reference),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    tx.commit().await?;
    workspace::notify(&app, h.desired.iter().map(|p| p.account_id).collect());
    Ok(Json(Prepared {
        snapshot: h,
        packages,
        expires_at: expires.timestamp(),
    }))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    device_id: Uuid,
    operation_id: Uuid,
    expected_cursor: i64,
    expected_epoch: i64,
    roster_version: i64,
    kind: String,
    bytes: String,
    roster: Vec<Leaf>,
    #[serde(default)]
    welcome: Option<String>,
    #[serde(default)]
    packages: Option<Vec<Uuid>>,
}
#[derive(FromRow)]
struct EventRow {
    cursor: i64,
    operation_id: Uuid,
    account_id: Uuid,
    device_id: Uuid,
    request_hash: Vec<u8>,
    kind: String,
    epoch: i64,
    roster_version: i64,
    bytes: Vec<u8>,
    roster: String,
    created_at: DateTime<Utc>,
}
#[derive(Serialize)]
struct Event {
    cursor: i64,
    operation_id: Uuid,
    device_id: Uuid,
    kind: String,
    epoch: i64,
    roster_version: i64,
    bytes: String,
    roster: Vec<Leaf>,
    created_at: DateTime<Utc>,
}
fn event(r: EventRow) -> Result<Event> {
    Ok(Event {
        cursor: r.cursor,
        operation_id: r.operation_id,
        device_id: r.device_id,
        kind: r.kind,
        epoch: r.epoch,
        roster_version: r.roster_version,
        bytes: STANDARD.encode(r.bytes),
        roster: parse_roster(&r.roster)?,
        created_at: r.created_at,
    })
}
async fn lookup(tx: &mut Tx<'_>, id: Uuid, op: Uuid) -> Result<Option<EventRow>> {
    Ok(sqlx::query_as("SELECT cursor,operation_id,account_id,device_id,request_hash,kind,epoch,roster_version,bytes,roster,created_at FROM crypto_events WHERE conversation_id=$1 AND operation_id=$2").bind(id).bind(op).fetch_optional(&mut **tx).await?)
}
fn validate_roster(desired: &[Participant], roster: &[Leaf]) -> Result<()> {
    let mut leaves = HashSet::new();
    let mut devices = HashSet::new();
    if desired.len() != roster.len() || roster.len() > 32 {
        return Err(fail(StatusCode::BAD_REQUEST));
    }
    for l in roster {
        if l.leaf_index >= 32
            || !leaves.insert(l.leaf_index)
            || !devices.insert(l.device_id)
            || !desired.iter().any(|p| {
                p.account_id == l.account_id
                    && p.device_id == l.device_id
                    && p.signature_key == l.signature_key
            })
        {
            return Err(fail(StatusCode::BAD_REQUEST));
        }
    }
    Ok(())
}
async fn submit(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Submission>,
) -> Result<Json<Event>> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let h = head(&mut tx, id, user.id).await?;
    own_device(&mut tx, user.id, input.device_id).await?;
    // Canonical struct serialization ignores object key ordering, but preserves array ordering.
    let canonical = serde_json::to_vec(&input).map_err(|_| fail(StatusCode::BAD_REQUEST))?;
    let hash = Sha256::digest(canonical).to_vec();
    // Receipt first: accepted retries survive changed policy/head while membership is required.
    if let Some(old) = lookup(&mut tx, id, input.operation_id).await? {
        if old.account_id != user.id || old.device_id != input.device_id || old.request_hash != hash
        {
            return Err(fail(StatusCode::CONFLICT));
        }
        return Ok(Json(event(old)?));
    }
    policy(&h)?;
    if input.expected_cursor != h.cursor
        || input.expected_epoch != h.epoch
        || input.roster_version != h.roster_version
    {
        return Err(fail(StatusCode::CONFLICT));
    }
    let bytes = decode(
        &input.bytes,
        if input.kind == "application" {
            32768
        } else {
            ITEM
        },
    )?;
    let welcome = input
        .welcome
        .as_deref()
        .map(|s| decode(s, ITEM))
        .transpose()?;
    let mut roster = input.roster.clone();
    roster.sort_by_key(|l| l.account_id);
    validate_roster(&h.desired, &roster)?;
    let epoch;
    let mut selected = Vec::new();
    match input.kind.as_str() {
        "application" => {
            let mut old = h.roster.clone();
            old.sort_by_key(|l| l.account_id);
            if !h.initialized
                || h.applied_version != h.roster_version
                || roster != old
                || welcome.is_some()
                || input.packages.as_ref().is_some_and(|p| !p.is_empty())
            {
                return Err(fail(StatusCode::CONFLICT));
            }
            epoch = h.epoch;
        }
        "init" | "commit" => {
            if (input.kind == "init") == h.initialized {
                return Err(fail(StatusCode::CONFLICT));
            }
            if h.initialized
                && !h
                    .roster
                    .iter()
                    .any(|l| l.account_id == user.id && l.device_id == input.device_id)
            {
                return Err(fail(StatusCode::FORBIDDEN));
            }
            let a = attempt(&mut tx, id, input.operation_id)
                .await?
                .ok_or(fail(StatusCode::CONFLICT))?;
            let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await?;
            if a.completed
                || a.account_id != user.id
                || a.device_id != input.device_id
                || a.roster_version != h.roster_version
                || a.expires_at <= now
            {
                return Err(fail(StatusCode::CONFLICT));
            }
            selected = reserved(&mut tx, id, input.operation_id).await?;
            let required: HashSet<Uuid> = h
                .desired
                .iter()
                .filter(|p| {
                    !h.initialized
                        || !h.roster.iter().any(|l| {
                            l.account_id == p.account_id
                                && l.device_id == p.device_id
                                && l.signature_key == p.signature_key
                        })
                })
                .map(|p| p.device_id)
                .collect();
            let reserved_devices: HashSet<Uuid> = selected.iter().map(|p| p.device_id).collect();
            let mut supplied = input.packages.clone().unwrap_or_default();
            supplied.sort();
            let mut ids: Vec<Uuid> = selected.iter().map(|p| p.id).collect();
            ids.sort();
            if supplied != ids
                || required != reserved_devices
                || selected.iter().any(|p| p.expires_at <= now)
                || (welcome.is_some() != selected.iter().any(|p| p.device_id != input.device_id))
            {
                return Err(fail(StatusCode::CONFLICT));
            }
            // Existing leaves may only be removed, not silently moved/re-keyed.
            if h.initialized
                && roster.iter().any(|l| {
                    h.roster
                        .iter()
                        .find(|old| old.device_id == l.device_id)
                        .is_some_and(|old| old != l)
                })
            {
                return Err(fail(StatusCode::BAD_REQUEST));
            }
            epoch = h.epoch.checked_add(1).ok_or(fail(StatusCode::CONFLICT))?;
            sqlx::query("UPDATE crypto_preparations SET completed=true WHERE conversation_id=$1 AND operation_id=$2").bind(id).bind(input.operation_id).execute(&mut *tx).await?;
        }
        _ => return Err(fail(StatusCode::BAD_REQUEST)),
    }
    write_budget(&mut tx, user.id).await?;
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM crypto_events WHERE account_id=$1")
        .bind(user.id)
        .fetch_one(&mut *tx)
        .await?;
    let conversation_total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM crypto_events WHERE conversation_id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if total >= 10000 || conversation_total >= 10000 {
        return Err(fail(StatusCode::TOO_MANY_REQUESTS));
    }
    let cursor = h.cursor.checked_add(1).ok_or(fail(StatusCode::CONFLICT))?;
    let roster_json =
        serde_json::to_string(&roster).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR))?;
    sqlx::query("INSERT INTO crypto_events(conversation_id,cursor,operation_id,account_id,device_id,request_hash,kind,epoch,roster_version,bytes,roster) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
        .bind(id).bind(cursor).bind(input.operation_id).bind(user.id).bind(input.device_id).bind(hash).bind(&input.kind).bind(epoch).bind(h.roster_version).bind(bytes).bind(&roster_json).execute(&mut *tx).await?;
    sqlx::query("UPDATE conversations SET crypto_cursor=$2,crypto_epoch=$3,applied_version=$4,crypto_roster=$5 WHERE id=$1").bind(id).bind(cursor).bind(epoch).bind(h.roster_version).bind(&roster_json).execute(&mut *tx).await?;
    if let Some(w) = welcome {
        for p in selected {
            // The committer retains local state; Welcome admits only other devices.
            if p.device_id == input.device_id {
                continue;
            }
            sqlx::query("INSERT INTO crypto_welcomes(conversation_id,device_id,package_id,cursor,epoch,bytes,roster) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(conversation_id,device_id) DO UPDATE SET package_id=EXCLUDED.package_id,cursor=EXCLUDED.cursor,epoch=EXCLUDED.epoch,bytes=EXCLUDED.bytes,roster=EXCLUDED.roster")
                .bind(id).bind(p.device_id).bind(p.id).bind(cursor).bind(epoch).bind(&w).bind(&roster_json).execute(&mut *tx).await?;
        }
    }
    let accepted = event(
        lookup(&mut tx, id, input.operation_id)
            .await?
            .ok_or(fail(StatusCode::INTERNAL_SERVER_ERROR))?,
    )?;
    tx.commit().await?;
    workspace::notify(&app, h.desired.iter().map(|p| p.account_id).collect());
    Ok(Json(accepted))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Since {
    #[serde(default)]
    after: i64,
    #[serde(default = "page_limit")]
    limit: i64,
}
fn page_limit() -> i64 {
    100
}
#[derive(Serialize)]
struct Page {
    events: Vec<Event>,
    head: Snapshot,
}
async fn events(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    Query(q): Query<Since>,
    headers: HeaderMap,
) -> Result<Json<Page>> {
    if q.after < 0 || !(1..=100).contains(&q.limit) {
        return Err(fail(StatusCode::BAD_REQUEST));
    }
    let (mut tx, user) = authorized(&app, &headers).await?;
    let h = head(&mut tx, id, user.id).await?;
    // Bound encoded response size too; cursor on last returned event is the next `after`.
    let rows: Vec<EventRow> = sqlx::query_as("SELECT cursor,operation_id,account_id,device_id,request_hash,kind,epoch,roster_version,bytes,roster,created_at FROM crypto_events WHERE conversation_id=$1 AND cursor>$2 ORDER BY cursor LIMIT $3").bind(id).bind(q.after).bind(q.limit).fetch_all(&mut *tx).await?;
    let mut out = Vec::new();
    let mut size = 0;
    for r in rows {
        let e = event(r)?;
        let n = serde_json::to_vec(&e)
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR))?
            .len();
        if size + n > BUNDLE - 65536 {
            break;
        }
        size += n;
        out.push(e);
    }
    Ok(Json(Page {
        events: out,
        head: h,
    }))
}
async fn receipt(
    State(app): State<App>,
    Path((id, op)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Json<Event>> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    head(&mut tx, id, user.id).await?;
    let r = lookup(&mut tx, id, op)
        .await?
        .ok_or(fail(StatusCode::NOT_FOUND))?;
    if r.account_id != user.id {
        return Err(fail(StatusCode::NOT_FOUND));
    }
    Ok(Json(event(r)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WelcomeQuery {
    device_id: Uuid,
}
#[derive(FromRow)]
struct WelcomeRow {
    bytes: Vec<u8>,
    package_id: Uuid,
    cursor: i64,
    epoch: i64,
    roster_version: i64,
    created_at: DateTime<Utc>,
    roster: String,
}
async fn welcome(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    Query(q): Query<WelcomeQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    head(&mut tx, id, user.id).await?;
    own_device(&mut tx, user.id, q.device_id).await?;
    let w = sqlx::query_as::<_, WelcomeRow>("SELECT w.bytes,w.package_id,w.cursor,w.epoch,e.roster_version,e.created_at,w.roster FROM crypto_welcomes w JOIN crypto_events e ON e.conversation_id=w.conversation_id AND e.cursor=w.cursor WHERE w.conversation_id=$1 AND w.device_id=$2").bind(id).bind(q.device_id).fetch_optional(&mut *tx).await?;
    Ok(Json(match w {
        Some(w) => {
            serde_json::json!({"bytes":STANDARD.encode(w.bytes),"package_id":w.package_id,"cursor":w.cursor,"epoch":w.epoch,"roster_version":w.roster_version,"created_at":w.created_at,"roster":parse_roster(&w.roster)?})
        }
        None => serde_json::Value::Null,
    }))
}
#[cfg(test)]
#[path = "messaging_router_tests.rs"]
mod router_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_base64_and_sizes() {
        assert!(decode("YQ==", 1).is_ok());
        assert!(decode("YQ", 1).is_err());
        assert!(decode("", 1).is_err());
        assert!(decode("YWI=", 1).is_err());
    }
    #[test]
    fn metadata_exact_and_unique() {
        let p = Participant {
            account_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            signature_key: STANDARD.encode([0; 32]),
        };
        let mut l = Leaf {
            account_id: p.account_id,
            device_id: p.device_id,
            signature_key: p.signature_key.clone(),
            leaf_index: 0,
        };
        assert!(validate_roster(&[p.clone()], &[l.clone()]).is_ok());
        l.leaf_index = 32;
        assert!(validate_roster(&[p], &[l]).is_err());
    }
    #[test]
    fn strict_json_and_canonical_request() {
        let a = format!(
            r#"{{"device_id":"{}","operation_id":"{}","expected_cursor":0,"expected_epoch":0,"roster_version":1,"kind":"init","bytes":"YQ==","roster":[]}}"#,
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let input: Submission = serde_json::from_str(&a).unwrap();
        let mut reordered: serde_json::Value = serde_json::from_str(&a).unwrap();
        let other: Submission = serde_json::from_value(reordered.clone()).unwrap();
        assert_eq!(
            serde_json::to_vec(&input).unwrap(),
            serde_json::to_vec(&other).unwrap()
        );
        reordered["plaintext"] = serde_json::json!("no");
        assert!(serde_json::from_value::<Submission>(reordered).is_err());
    }
    #[tokio::test]
    async fn route_body_limit_overrides_global_default() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn accept_json(Json(_): Json<serde_json::Value>) -> StatusCode {
            StatusCode::NO_CONTENT
        }
        let router = Router::new()
            .route(
                "/large",
                post(accept_json).layer(DefaultBodyLimit::max(BUNDLE)),
            )
            .route("/small", post(accept_json))
            .layer(DefaultBodyLimit::max(4096));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let body = serde_json::to_string(&"x".repeat(5000)).unwrap();
        for (path, expected) in [("/large", "HTTP/1.1 204"), ("/small", "HTTP/1.1 413")] {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let request = format!(
                "POST {path} HTTP/1.1
Host: localhost
Content-Type: application/json
Content-Length: {}
Connection: close

{body}",
                body.len()
            );
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(String::from_utf8(response).unwrap().starts_with(expected));
        }
        server.abort();
    }
    // Run explicitly against a dedicated database with migrations 0001..0004 applied.
    // Everything inserted here rolls back. No production DATABASE_URL fallback.
    #[tokio::test]
    #[ignore = "requires migrated TEST_DATABASE_URL"]
    async fn sql_policy_and_burned_package_invariants() {
        assert_eq!(
            std::env::var("TEST_MESSAGING_DISPOSABLE").as_deref(),
            Ok("1"),
            "requires an explicitly disposable test database"
        );
        let db = PgPoolOptions::new()
            .max_connections(1)
            .connect(
                &std::env::var("TEST_DATABASE_URL").expect("dedicated migrated test DB required"),
            )
            .await
            .unwrap();
        let mut tx = db.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(706318421)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let id = Uuid::new_v4();
        for account in [a, b] {
            sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
                .bind(account)
                .bind(format!("t_{}", &account.simple().to_string()[..28]))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        sqlx::query("INSERT INTO conversations(id) VALUES($1)")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO members(conversation_id,user_id) VALUES($1,$2),($1,$3)")
            .bind(id)
            .bind(a)
            .bind(b)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(
            head(&mut tx, id, a).await.unwrap().status,
            "missing_devices"
        );
        let da = Uuid::new_v4();
        let dbid = Uuid::new_v4();
        for (account, device) in [(a, da), (b, dbid)] {
            sqlx::query(
                "INSERT INTO crypto_devices(account_id,device_id,signature_key) VALUES($1,$2,$3)",
            )
            .bind(account)
            .bind(device)
            .bind(vec![0u8; 32])
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        let h = head(&mut tx, id, a).await.unwrap();
        assert!(h.ready);
        assert_eq!(h.status, "uninitialized");
        sqlx::query("INSERT INTO blocks(blocker_id,blocked_id) VALUES($1,$2)")
            .bind(b)
            .bind(a)
            .execute(&mut *tx)
            .await
            .unwrap();
        let h = head(&mut tx, id, a).await.unwrap();
        assert_eq!(h.status, "blocked");
        assert!(!h.ready);
        assert!(policy(&h).is_err());
        sqlx::query("DELETE FROM blocks WHERE blocker_id=$1 AND blocked_id=$2")
            .bind(b)
            .bind(a)
            .execute(&mut *tx)
            .await
            .unwrap();
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        sqlx::query("UPDATE conversations SET direct_low=$2,direct_high=$3 WHERE id=$1")
            .bind(id)
            .bind(low)
            .bind(high)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(head(&mut tx, id, a).await.unwrap().status, "not_friends");
        sqlx::query("INSERT INTO friendships(user_low,user_high,requester_id,status) VALUES($1,$2,$1,'accepted')").bind(low).bind(high).execute(&mut *tx).await.unwrap();
        assert!(head(&mut tx, id, a).await.unwrap().ready);
        let op = Uuid::new_v4();
        let kp = Uuid::new_v4();
        sqlx::query("INSERT INTO crypto_preparations(conversation_id,operation_id,account_id,device_id,roster_version,expires_at) VALUES($1,$2,$3,$4,1,clock_timestamp()-interval '1 second')").bind(id).bind(op).bind(a).bind(da).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO crypto_packages(id,account_id,device_id,bytes,reference,expires_at,burned,conversation_id,operation_id) VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval '1 day',true,$6,$7)").bind(kp).bind(a).bind(da).bind(vec![1u8]).bind(kp.as_bytes().to_vec()).bind(id).bind(op).execute(&mut *tx).await.unwrap();
        let inventory: i64 = sqlx::query_scalar("SELECT count(*) FROM crypto_packages WHERE device_id=$1 AND NOT burned AND expires_at>clock_timestamp()").bind(da).fetch_one(&mut *tx).await.unwrap();
        assert_eq!(inventory, 0);
        assert_eq!(reserved(&mut tx, id, op).await.unwrap().len(), 1);
        sqlx::query("UPDATE conversations SET crypto_epoch=1,applied_version=1,roster_version=2 WHERE id=$1").bind(id).execute(&mut *tx).await.unwrap();
        assert_eq!(
            head(&mut tx, id, a).await.unwrap().status,
            "reconciliation_required"
        );
        sqlx::query("DELETE FROM members WHERE conversation_id=$1 AND user_id=$2")
            .bind(id)
            .bind(b)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(head(&mut tx, id, b).await.is_err());
        tx.rollback().await.unwrap();
    }
}
