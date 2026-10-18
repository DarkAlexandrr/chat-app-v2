use super::*;
use axum::extract::Path;
use chrono::{DateTime, Utc};

pub fn routes() -> Router<App> {
    Router::new()
        .route("/api/friends", get(list))
        .route("/api/friends/requests", post(request))
        .route("/api/friends/{id}/accept", post(accept))
        .route("/api/friends/{id}/remove", post(remove))
        .route("/api/friends/{id}/block", post(block))
        .route("/api/friends/{id}/unblock", post(unblock))
}
/// Error with a user-facing explanation, for outcomes the generic status text cannot describe.
pub fn refuse(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error": status.canonical_reason().unwrap_or("Error"), "message": message}))).into_response()
}
fn pair(a: Uuid, b: Uuid) -> (Uuid, Uuid) {
    if a < b {
        (a, b)
    } else {
        (b, a)
    }
}

#[derive(FromRow)]
struct Relation {
    id: Uuid,
    username: String,
    status: String,
    requester_id: Uuid,
    created_at: DateTime<Utc>,
    conversation_id: Option<Uuid>,
}
#[derive(Serialize)]
struct Person {
    id: Uuid,
    username: String,
    since: DateTime<Utc>,
    conversation_id: Option<Uuid>,
}
#[derive(Serialize, FromRow)]
struct Blocked {
    id: Uuid,
    username: String,
    since: DateTime<Utc>,
}
#[derive(Serialize, Default)]
struct Friends {
    friends: Vec<Person>,
    incoming: Vec<Person>,
    outgoing: Vec<Person>,
    blocked: Vec<Blocked>,
}

async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<Friends>> {
    let user = current(&app, &headers).await?;
    let rows = sqlx::query_as::<_, Relation>(
        "SELECT u.id,u.username,f.status,f.requester_id,COALESCE(f.accepted_at,f.created_at) AS created_at,c.id AS conversation_id \
         FROM friendships f JOIN users u ON u.id=CASE WHEN f.user_low=$1 THEN f.user_high ELSE f.user_low END \
         LEFT JOIN conversations c ON c.direct_low=f.user_low AND c.direct_high=f.user_high \
         WHERE f.user_low=$1 OR f.user_high=$1 ORDER BY u.username LIMIT 1000")
        .bind(user.id).fetch_all(&app.db).await?;
    let mut out = Friends::default();
    for r in rows {
        let person = Person {
            id: r.id,
            username: r.username,
            since: r.created_at,
            conversation_id: r.conversation_id,
        };
        if r.status == "accepted" {
            out.friends.push(person)
        } else if r.requester_id == user.id {
            out.outgoing.push(person)
        } else {
            out.incoming.push(person)
        }
    }
    out.blocked = sqlx::query_as::<_, Blocked>("SELECT u.id,u.username,b.created_at AS since FROM blocks b JOIN users u ON u.id=b.blocked_id WHERE b.blocker_id=$1 ORDER BY u.username LIMIT 1000")
        .bind(user.id).fetch_all(&app.db).await?;
    Ok(Json(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FriendRequest {
    username: String,
}
async fn request(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<FriendRequest>,
) -> Result<Response> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    limit(&app, peer.ip())?;
    let username = input.username.trim();
    if !valid_username(username) {
        return Ok(refuse(
            StatusCode::BAD_REQUEST,
            "Usernames contain 3–32 lowercase letters, numbers or underscores.",
        ));
    }
    let target: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE username=$1")
        .bind(username)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(target) = target else {
        return Ok(refuse(
            StatusCode::NOT_FOUND,
            "No account with that username exists.",
        ));
    };
    if target == user.id {
        return Ok(refuse(
            StatusCode::BAD_REQUEST,
            "You cannot send a friend request to yourself.",
        ));
    }
    let (low, high) = pair(user.id, target);
    // Lock both accounts in a fixed order so concurrent requests for one pair serialize.
    sqlx::query("SELECT id FROM users WHERE id IN ($1,$2) ORDER BY id FOR UPDATE")
        .bind(low)
        .bind(high)
        .execute(&mut *tx)
        .await?;
    let blocked_by_me: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM blocks WHERE blocker_id=$1 AND blocked_id=$2)",
    )
    .bind(user.id)
    .bind(target)
    .fetch_one(&mut *tx)
    .await?;
    if blocked_by_me {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "You blocked this person. Unblock them first.",
        ));
    }
    let blocked_by_them: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM blocks WHERE blocker_id=$1 AND blocked_id=$2)",
    )
    .bind(target)
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await?;
    if blocked_by_them {
        return Ok(refuse(
            StatusCode::FORBIDDEN,
            "You cannot send a friend request to this person.",
        ));
    }
    let existing: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT status,requester_id FROM friendships WHERE user_low=$1 AND user_high=$2 FOR UPDATE",
    )
    .bind(low)
    .bind(high)
    .fetch_optional(&mut *tx)
    .await?;
    let accepted = match existing {
        Some((status, _)) if status == "accepted" => {
            return Ok(refuse(StatusCode::CONFLICT, "You are already friends."))
        }
        Some((_, requester)) if requester == user.id => {
            return Ok(refuse(StatusCode::CONFLICT, "Friend request already sent."))
        }
        // They already asked us: sending a request back accepts theirs.
        Some(_) => {
            befriend(&mut tx, low, high).await?;
            true
        }
        None => {
            let pending: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM friendships WHERE requester_id=$1 AND status='pending'",
            )
            .bind(user.id)
            .fetch_one(&mut *tx)
            .await?;
            if pending >= 100 {
                return Ok(refuse(
                    StatusCode::TOO_MANY_REQUESTS,
                    "You have too many pending friend requests. Wait for answers or cancel some.",
                ));
            }
            sqlx::query("INSERT INTO friendships(user_low,user_high,requester_id,status) VALUES($1,$2,$3,'pending')").bind(low).bind(high).bind(user.id).execute(&mut *tx).await?;
            false
        }
    };
    let affected = affected(&mut tx, user.id, target).await?;
    tx.commit().await?;
    workspace::notify(&app, affected);
    Ok(Json(serde_json::json!({"accepted": accepted})).into_response())
}
/// Marks the pair as friends and makes sure their direct conversation exists with both members.
async fn befriend(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    low: Uuid,
    high: Uuid,
) -> Result<()> {
    sqlx::query("UPDATE friendships SET status='accepted',accepted_at=now() WHERE user_low=$1 AND user_high=$2").bind(low).bind(high).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO conversations(id,title,direct_low,direct_high) VALUES($1,'Direct message',$2,$3) ON CONFLICT (direct_low,direct_high) DO NOTHING")
        .bind(Uuid::new_v4()).bind(low).bind(high).execute(&mut **tx).await?;
    let id: Uuid =
        sqlx::query_scalar("SELECT id FROM conversations WHERE direct_low=$1 AND direct_high=$2")
            .bind(low)
            .bind(high)
            .fetch_one(&mut **tx)
            .await?;
    sqlx::query(
        "INSERT INTO members(conversation_id,user_id) VALUES($1,$2),($1,$3) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(low)
    .bind(high)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
async fn accept(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let (low, high) = pair(user.id, id);
    let requester: Option<Uuid> = sqlx::query_scalar("SELECT requester_id FROM friendships WHERE user_low=$1 AND user_high=$2 AND status='pending' FOR UPDATE").bind(low).bind(high).fetch_optional(&mut *tx).await?;
    // Only the recipient of a pending request can accept it.
    if id == user.id || requester != Some(id) {
        return Err(Failure(StatusCode::NOT_FOUND));
    }
    befriend(&mut tx, low, high).await?;
    let affected = affected(&mut tx, user.id, id).await?;
    tx.commit().await?;
    workspace::notify(&app, affected);
    Ok(StatusCode::NO_CONTENT)
}
/// Declines an incoming request, cancels an outgoing one, or removes a friend.
async fn remove(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let (low, high) = pair(user.id, id);
    let deleted = sqlx::query("DELETE FROM friendships WHERE user_low=$1 AND user_high=$2")
        .bind(low)
        .bind(high)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() != 1 {
        return Err(Failure(StatusCode::NOT_FOUND));
    }
    let affected = affected(&mut tx, user.id, id).await?;
    tx.commit().await?;
    workspace::notify(&app, affected);
    Ok(StatusCode::NO_CONTENT)
}
async fn block(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    limit(&app, peer.ip())?;
    if id == user.id {
        return Err(Failure(StatusCode::BAD_REQUEST));
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        return Err(Failure(StatusCode::NOT_FOUND));
    }
    let (low, high) = pair(user.id, id);
    sqlx::query("INSERT INTO blocks(blocker_id,blocked_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(user.id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    // Pending requests are dropped; an accepted friendship is kept so unblocking restores the chat.
    sqlx::query("DELETE FROM friendships WHERE user_low=$1 AND user_high=$2 AND status='pending'")
        .bind(low)
        .bind(high)
        .execute(&mut *tx)
        .await?;
    let affected = affected(&mut tx, user.id, id).await?;
    tx.commit().await?;
    workspace::notify(&app, affected);
    Ok(StatusCode::NO_CONTENT)
}
async fn unblock(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let (mut tx, user) = authorized(&app, &headers).await?;
    let deleted = sqlx::query("DELETE FROM blocks WHERE blocker_id=$1 AND blocked_id=$2")
        .bind(user.id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() != 1 {
        return Err(Failure(StatusCode::NOT_FOUND));
    }
    let affected = affected(&mut tx, user.id, id).await?;
    tx.commit().await?;
    workspace::notify(&app, affected);
    Ok(StatusCode::NO_CONTENT)
}

// A pair policy change also invalidates snapshots for every affected group member.
async fn affected(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    a: Uuid,
    b: Uuid,
) -> Result<Vec<Uuid>> {
    let mut users: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT user_id FROM members WHERE conversation_id IN (SELECT conversation_id FROM members WHERE user_id IN ($1,$2))").bind(a).bind(b).fetch_all(&mut **tx).await?;
    users.extend([a, b]);
    users.sort();
    users.dedup();
    Ok(users)
}
