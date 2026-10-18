use super::*;
use axum::extract::{
    ws::{Message, WebSocketUpgrade},
    Path, Query,
};
use chrono::{DateTime, Utc};
use tokio::sync::{broadcast, OwnedSemaphorePermit};

pub fn routes() -> Router<App> {
    Router::new()
        .route("/api/capabilities", get(capabilities))
        .route("/api/conversations", get(conversations).post(create))
        .route("/api/conversations/{id}/members", get(members))
        .route("/api/conversations/{id}/leave", post(leave))
        .route("/api/directory", get(directory))
        .route("/api/sessions", get(sessions))
        .route("/api/sessions/{id}/revoke", post(revoke_one))
        .route("/api/admin/invitations", post(invite))
        .route("/api/events", get(events))
}
async fn capabilities(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    current(&app, &headers).await?;
    let enabled = std::env::var("MESSAGING_ENABLED").as_deref() == Ok("true");
    Ok(Json(
        serde_json::json!({"messaging":enabled,"attachments":false,"calls":false,"audit":false,"reason":if enabled { "Encrypted text messaging: one browser/device per account; no recovery or attachments." } else { "Encrypted messaging is disabled by the operator." }}),
    ))
}
#[derive(Serialize, FromRow)]
struct Conversation {
    id: Uuid,
    title: String,
    owner_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    member_count: i64,
    direct: bool,
    peer_id: Option<Uuid>,
    peer: Option<String>,
    status: String,
}
/// For direct conversations, `status` says whether the pair may chat: ok, blocked_by_me, blocked_by_them or not_friends.
async fn conversations(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<Vec<Conversation>>> {
    let user = current(&app, &headers).await?;
    Ok(Json(sqlx::query_as::<_, Conversation>(
        "SELECT x.id,x.title,x.owner_id,x.created_at,x.member_count,x.peer_id IS NOT NULL AS direct,x.peer_id,u.username AS peer, \
         CASE WHEN x.peer_id IS NULL THEN 'ok' \
              WHEN EXISTS(SELECT 1 FROM blocks WHERE blocker_id=$1 AND blocked_id=x.peer_id) THEN 'blocked_by_me' \
              WHEN EXISTS(SELECT 1 FROM blocks WHERE blocker_id=x.peer_id AND blocked_id=$1) THEN 'blocked_by_them' \
              WHEN NOT EXISTS(SELECT 1 FROM friendships WHERE user_low=x.direct_low AND user_high=x.direct_high AND status='accepted') THEN 'not_friends' \
              ELSE 'ok' END AS status \
         FROM (SELECT c.*,(SELECT count(*) FROM members WHERE conversation_id=c.id) AS member_count, \
               CASE WHEN c.direct_low=$1 THEN c.direct_high WHEN c.direct_high=$1 THEN c.direct_low END AS peer_id \
               FROM conversations c JOIN members m ON m.conversation_id=c.id WHERE m.user_id=$1) x \
         LEFT JOIN users u ON u.id=x.peer_id ORDER BY x.created_at DESC,x.id DESC LIMIT 200")
        .bind(user.id).fetch_all(&app.db).await?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewConversation {
    title: String,
    usernames: Vec<String>,
}
async fn create(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<NewConversation>,
) -> Result<Response> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    limit(&app, peer.ip())?;
    let title = input.title.trim();
    if title.is_empty()
        || title.chars().count() > 80
        || title.chars().any(char::is_control)
        || input.usernames.is_empty()
        || input.usernames.len() > 31
    {
        return Err(Failure(StatusCode::BAD_REQUEST));
    }
    let mut usernames = input.usernames;
    usernames.sort();
    usernames.dedup();
    // Limit owned conversations, serializing concurrent creates for this account.
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM conversations WHERE creator_id=$1")
        .bind(user.id)
        .fetch_one(&mut *tx)
        .await?;
    if count >= 100 {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS));
    }
    let found =
        sqlx::query_as::<_, User>("SELECT id,username,is_admin FROM users WHERE username=ANY($1)")
            .bind(&usernames)
            .fetch_all(&mut *tx)
            .await?;
    if found.len() != usernames.len() {
        return Err(Failure(StatusCode::BAD_REQUEST));
    }
    // Groups may only include accepted friends of the creator with no block in either direction.
    let others: Vec<Uuid> = found
        .iter()
        .map(|u| u.id)
        .filter(|id| *id != user.id)
        .collect();
    let allowed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM unnest($2::uuid[]) AS o(id) WHERE EXISTS(SELECT 1 FROM friendships f WHERE f.user_low=LEAST($1,o.id) AND f.user_high=GREATEST($1,o.id) AND f.status='accepted') \
         AND NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.blocker_id=$1 AND b.blocked_id=o.id) OR (b.blocker_id=o.id AND b.blocked_id=$1))")
        .bind(user.id).bind(&others).fetch_one(&mut *tx).await?;
    if allowed != others.len() as i64 {
        return Ok(friends::refuse(
            StatusCode::FORBIDDEN,
            "You can only add your friends to a conversation.",
        ));
    }
    let mut ids: Vec<Uuid> = found.into_iter().map(|u| u.id).collect();
    ids.push(user.id);
    ids.sort();
    ids.dedup();
    if ids.len() < 2 {
        return Err(Failure(StatusCode::BAD_REQUEST));
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO conversations(id,title,owner_id,creator_id) VALUES($1,$2,$3,$3)")
        .bind(id)
        .bind(title)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    for member in &ids {
        sqlx::query("INSERT INTO members(conversation_id,user_id) VALUES($1,$2)")
            .bind(id)
            .bind(member)
            .execute(&mut *tx)
            .await?;
    }
    let created_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM conversations WHERE id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    let member_count = ids.len() as i64;
    notify(&app, ids);
    Ok(Json(Conversation {
        id,
        title: title.into(),
        owner_id: Some(user.id),
        created_at,
        member_count,
        direct: false,
        peer_id: None,
        peer: None,
        status: "ok".into(),
    })
    .into_response())
}
async fn require_member(app: &App, id: Uuid, user: Uuid) -> Result<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM members WHERE conversation_id=$1 AND user_id=$2)",
    )
    .bind(id)
    .bind(user)
    .fetch_one(&app.db)
    .await?;
    if !exists {
        return Err(Failure(StatusCode::NOT_FOUND));
    }
    Ok(())
}
#[derive(Serialize, FromRow)]
struct Member {
    id: Uuid,
    username: String,
}
async fn members(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Vec<Member>>> {
    let user = current(&app, &headers).await?;
    require_member(&app, id, user.id).await?;
    Ok(Json(sqlx::query_as::<_, Member>("SELECT u.id,u.username FROM users u JOIN members m ON m.user_id=u.id WHERE m.conversation_id=$1 ORDER BY u.username LIMIT 32").bind(id).fetch_all(&app.db).await?))
}
async fn leave(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let row: Option<(Option<Uuid>, Option<Uuid>)> =
        sqlx::query_as("SELECT owner_id,direct_low FROM conversations WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let deleted = sqlx::query("DELETE FROM members WHERE conversation_id=$1 AND user_id=$2")
        .bind(id)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() != 1 {
        return Err(Failure(StatusCode::NOT_FOUND));
    }
    // Returning early drops the transaction, which rolls back the membership delete.
    if matches!(row, Some((_, Some(_)))) {
        return Ok(friends::refuse(
            StatusCode::BAD_REQUEST,
            "Direct messages cannot be left. Remove or block the friend instead.",
        ));
    }
    let owner = row.and_then(|(owner, _)| owner);
    let mut affected: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM members WHERE conversation_id=$1 ORDER BY user_id")
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
    if affected.is_empty() {
        sqlx::query("UPDATE conversations SET archived=true,owner_id=NULL WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    } else if owner == Some(user.id) {
        sqlx::query("UPDATE conversations SET owner_id=$2 WHERE id=$1")
            .bind(id)
            .bind(affected[0])
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE conversations SET roster_version=roster_version+1 WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    affected.push(user.id);
    notify(&app, affected);
    Ok(StatusCode::NO_CONTENT.into_response())
}
#[derive(Deserialize)]
struct Search {
    q: String,
}
async fn directory(
    State(app): State<App>,
    Query(query): Query<Search>,
    headers: HeaderMap,
) -> Result<Json<Vec<Member>>> {
    current(&app, &headers).await?;
    if !(3..=32).contains(&query.q.len())
        || !query
            .q
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Failure(StatusCode::BAD_REQUEST));
    }
    // Literal prefix search: underscores must not act as LIKE wildcards.
    Ok(Json(sqlx::query_as::<_, Member>("SELECT id,username FROM users WHERE starts_with(username,$1) ORDER BY username LIMIT 20").bind(query.q).fetch_all(&app.db).await?))
}
#[derive(Serialize, FromRow)]
struct SessionInfo {
    id: Uuid,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}
async fn sessions(State(app): State<App>, headers: HeaderMap) -> Result<Json<Vec<SessionInfo>>> {
    let user = current(&app, &headers).await?;
    Ok(Json(sqlx::query_as::<_, SessionInfo>("SELECT id,created_at,expires_at FROM sessions WHERE user_id=$1 AND expires_at>now() ORDER BY created_at DESC LIMIT 100").bind(user.id).fetch_all(&app.db).await?))
}
async fn revoke_one(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let deleted = sqlx::query("DELETE FROM sessions WHERE id=$1 AND user_id=$2")
        .bind(id)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() != 1 {
        return Err(Failure(StatusCode::NOT_FOUND));
    }
    tx.commit().await?;
    notify(&app, vec![user.id]);
    Ok(StatusCode::NO_CONTENT)
}
async fn invite(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let user = current(&app, &headers).await?;
    if !user.is_admin {
        return Err(Failure(StatusCode::FORBIDDEN));
    }
    limit(&app, peer.ip())?;
    let raw = token();
    sqlx::query(
        "INSERT INTO invitations(token_hash,expires_at) VALUES($1,now()+interval '24 hours')",
    )
    .bind(digest(&raw))
    .execute(&app.db)
    .await?;
    Ok(Json(
        serde_json::json!({"invitation":raw,"expires_in_hours":24}),
    ))
}
pub fn notify(app: &App, users: Vec<Uuid>) {
    let _ = app.events.send(users);
}
async fn events(
    State(app): State<App>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(app.origin.as_str()) {
        return Err(Failure(StatusCode::FORBIDDEN));
    }
    let user = current(&app, &headers).await?;
    let permit = app
        .sockets
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure(StatusCode::SERVICE_UNAVAILABLE))?;
    Ok(ws
        .max_message_size(1024)
        .max_frame_size(1024)
        .on_upgrade(move |socket| stream(app, headers, user.id, permit, socket)))
}
async fn stream(
    app: App,
    headers: HeaderMap,
    user: Uuid,
    _permit: OwnedSemaphorePermit,
    mut socket: axum::extract::ws::WebSocket,
) {
    let mut receiver = app.events.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(20));
    loop {
        let signal = tokio::select! {
            event = receiver.recv() => match event {
                Ok(users) if users.contains(&user) => Some("refresh"),
                Ok(_) => None,
                Err(broadcast::error::RecvError::Lagged(_)) => Some("refresh"),
                Err(_) => break,
            },
            _ = tick.tick() => Some("heartbeat"),
            inbound = socket.recv() => match inbound {
                Some(Ok(Message::Pong(_))) => None,
                // Client application messages are not supported by this invalidation endpoint.
                _ => break,
            }
        };
        if let Some(signal) = signal {
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), current(&app, &headers)).await,
                Ok(Ok(_))
            ) {
                break;
            }
            if !matches!(
                tokio::time::timeout(
                    Duration::from_secs(5),
                    socket.send(Message::Text(signal.into()))
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), socket.send(Message::Close(None))).await;
}
