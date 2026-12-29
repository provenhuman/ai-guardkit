//! Zero-dependency async Redis / Valkey RESP2 state backend for multi-node GuardKit clusters.
//!
//! Synchronizes portable [`guardkit_core::StateSnapshot`] JSON (sessions, PoW/consent grace,
//! paywall credits, MCP tool pins, mandate usage) via a shared Redis/Valkey key using
//! pull -> CRDT merge (`import_state`) -> push (`SET key json EX ttl`) with bounded I/O and
//! graceful fallback to local sharded memory if Redis is transiently unreachable.

use std::time::Duration;

use guardkit_core::{GuardCore, StateSnapshot};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const REDIS_IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REDIS_BULK_BYTES: usize = 16 * 1024 * 1024; // 16 MiB hard cap

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedisEndpoint {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: Option<u32>,
}

/// Parse a `redis://[username:password@]host[:port][/db]` URL.
pub fn parse_redis_url(raw: &str) -> Result<RedisEndpoint, String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("redis://")
        .ok_or_else(|| format!("unsupported redis URL scheme (expected redis://): '{trimmed}'"))?;

    let (authority, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };

    let (username, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((user, pass)) => (
                if user.is_empty() {
                    None
                } else {
                    Some(user.to_string())
                },
                if pass.is_empty() {
                    None
                } else {
                    Some(pass.to_string())
                },
            ),
            None => (
                None,
                if u.is_empty() {
                    None
                } else {
                    Some(u.to_string())
                },
            ),
        },
        None => (None, None),
    };

    let (host, port) = if hostport.starts_with('[') {
        // IPv6 literal: [::1]:6379
        let end = hostport
            .find(']')
            .ok_or_else(|| "unclosed IPv6 bracket in redis URL".to_string())?;
        let h = &hostport[1..end];
        let after = &hostport[end + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>()
                .map_err(|_| format!("invalid redis port '{ps}'"))?
        } else if after.is_empty() {
            6379
        } else {
            return Err("invalid characters after IPv6 literal in redis URL".into());
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = hostport.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| format!("invalid redis port '{ps}'"))?;
        (h.to_string(), p)
    } else {
        (hostport.to_string(), 6379)
    };

    if host.is_empty() {
        return Err("empty host in redis URL".into());
    }

    let db = match path_part.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => Some(
            d.parse::<u32>()
                .map_err(|_| format!("invalid redis db index '{d}'"))?,
        ),
        None => None,
    };

    Ok(RedisEndpoint {
        host,
        port,
        username,
        password,
        db,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum RespValue {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Option<Vec<u8>>),
}

fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        buf.extend_from_slice(arg);
        buf.extend_from_slice(b"\r\n");
    }
    buf
}

async fn read_resp_line(reader: &mut BufReader<TcpStream>) -> Result<String, String> {
    let mut line = Vec::new();
    let n = tokio::time::timeout(REDIS_IO_TIMEOUT, reader.read_until(b'\n', &mut line))
        .await
        .map_err(|_| "redis read timeout".to_string())?
        .map_err(|e| format!("redis read error: {e}"))?;
    if n == 0 {
        return Err("redis connection closed unexpectedly".into());
    }
    while line.ends_with(b"\n") || line.ends_with(b"\r") {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| "invalid UTF-8 in redis response line".into())
}

async fn read_resp_value(reader: &mut BufReader<TcpStream>) -> Result<RespValue, String> {
    let line = read_resp_line(reader).await?;
    let mut chars = line.chars();
    let prefix = chars.next().ok_or_else(|| "empty redis response".to_string())?;
    let rest = chars.as_str();
    match prefix {
        '+' => Ok(RespValue::Simple(rest.to_string())),
        '-' => Ok(RespValue::Error(rest.to_string())),
        ':' => {
            let n = rest
                .parse::<i64>()
                .map_err(|_| format!("invalid redis integer '{rest}'"))?;
            Ok(RespValue::Integer(n))
        }
        '$' => {
            let len = rest
                .parse::<isize>()
                .map_err(|_| format!("invalid redis bulk length '{rest}'"))?;
            if len < 0 {
                return Ok(RespValue::Bulk(None));
            }
            let ulen = len as usize;
            if ulen > MAX_REDIS_BULK_BYTES {
                return Err(format!(
                    "redis bulk reply exceeds {MAX_REDIS_BULK_BYTES} byte limit"
                ));
            }
            let mut data = vec![0u8; ulen];
            tokio::time::timeout(REDIS_IO_TIMEOUT, reader.read_exact(&mut data))
                .await
                .map_err(|_| "redis bulk read timeout".to_string())?
                .map_err(|e| format!("redis bulk read error: {e}"))?;
            let mut crlf = [0u8; 2];
            tokio::time::timeout(REDIS_IO_TIMEOUT, reader.read_exact(&mut crlf))
                .await
                .map_err(|_| "redis crlf read timeout".to_string())?
                .map_err(|e| format!("redis crlf read error: {e}"))?;
            Ok(RespValue::Bulk(Some(data)))
        }
        other => Err(format!("unsupported RESP2 prefix '{other}'")),
    }
}

async fn send_cmd(
    reader: &mut BufReader<TcpStream>,
    args: &[&[u8]],
) -> Result<RespValue, String> {
    let bytes = encode_resp_command(args);
    tokio::time::timeout(REDIS_IO_TIMEOUT, reader.get_mut().write_all(&bytes))
        .await
        .map_err(|_| "redis write timeout".to_string())?
        .map_err(|e| format!("redis write error: {e}"))?;
    let val = read_resp_value(reader).await?;
    if let RespValue::Error(msg) = val {
        return Err(format!("redis error: {msg}"));
    }
    Ok(val)
}

async fn connect_authenticated(ep: &RedisEndpoint) -> Result<BufReader<TcpStream>, String> {
    let stream = tokio::time::timeout(
        REDIS_IO_TIMEOUT,
        TcpStream::connect((ep.host.as_str(), ep.port)),
    )
    .await
    .map_err(|_| format!("redis connect timeout ({}:{})", ep.host, ep.port))?
    .map_err(|e| format!("redis connect error ({}:{}): {e}", ep.host, ep.port))?;
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream);

    if let Some(ref pass) = ep.password {
        if let Some(ref user) = ep.username {
            send_cmd(&mut reader, &[b"AUTH", user.as_bytes(), pass.as_bytes()]).await?;
        } else {
            send_cmd(&mut reader, &[b"AUTH", pass.as_bytes()]).await?;
        }
    }
    if let Some(db) = ep.db {
        let db_str = db.to_string();
        send_cmd(&mut reader, &[b"SELECT", db_str.as_bytes()]).await?;
    }
    Ok(reader)
}

/// Read-only startup restore from Redis/Valkey (`GET key` -> `core.import_state`).
/// Never writes back to Redis during initial recovery.
pub async fn restore_from_redis(
    ep: &RedisEndpoint,
    key: &str,
    core: &GuardCore,
) -> Result<usize, String> {
    let mut conn = connect_authenticated(ep).await?;
    let mut merged = 0usize;
    if let RespValue::Bulk(Some(raw)) = send_cmd(&mut conn, &[b"GET", key.as_bytes()]).await? {
        if !raw.is_empty() {
            if let Ok(remote_snap) = serde_json::from_slice::<StateSnapshot>(&raw) {
                merged = core.import_state(remote_snap);
            }
        }
    }
    Ok(merged)
}

/// Perform one bidirectional state sync cycle against Redis/Valkey:
/// 1) `GET key` -> merge remote snapshot via `import_state_periodic` (never resurrects spent credits)
/// 2) Export merged snapshot -> `SET key json EX ttl`
pub async fn sync_once(
    ep: &RedisEndpoint,
    key: &str,
    ttl_s: u64,
    core: &GuardCore,
) -> Result<usize, String> {
    let mut conn = connect_authenticated(ep).await?;

    let mut merged = 0usize;
    if let RespValue::Bulk(Some(raw)) = send_cmd(&mut conn, &[b"GET", key.as_bytes()]).await? {
        if !raw.is_empty() {
            if let Ok(remote_snap) = serde_json::from_slice::<StateSnapshot>(&raw) {
                merged = core.import_state_periodic(remote_snap);
            }
        }
    }

    let local_snap = core.export_state();
    let encoded = serde_json::to_vec(&local_snap)
        .map_err(|e| format!("serialize StateSnapshot: {e}"))?;
    let ttl_str = ttl_s.max(60).to_string();
    send_cmd(
        &mut conn,
        &[b"SET", key.as_bytes(), &encoded, b"EX", ttl_str.as_bytes()],
    )
    .await?;

    Ok(merged)
}

/// Spawn the background Redis/Valkey state synchronization task with final flush on shutdown.
pub fn spawn_redis_sync(
    ep: RedisEndpoint,
    key: String,
    ttl_s: u64,
    interval_s: u64,
    core: GuardCore,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let period = Duration::from_secs(interval_s.clamp(2, 3600));
        loop {
            tokio::select! {
                _ = tokio::time::sleep(period) => {
                    if let Err(e) = sync_once(&ep, &key, ttl_s, &core).await {
                        eprintln!("warning: redis state sync failed: {e}");
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = sync_once(&ep, &key, ttl_s, &core).await;
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[test]
    fn parses_redis_url_variants() {
        let e1 = parse_redis_url("redis://127.0.0.1:6379/2").unwrap();
        assert_eq!(e1.host, "127.0.0.1");
        assert_eq!(e1.port, 6379);
        assert_eq!(e1.db, Some(2));
        assert!(e1.password.is_none());

        let e2 = parse_redis_url("redis://default:s3cr3t@valkey.internal:6380/0").unwrap();
        assert_eq!(e2.username.as_deref(), Some("default"));
        assert_eq!(e2.password.as_deref(), Some("s3cr3t"));
        assert_eq!(e2.host, "valkey.internal");
        assert_eq!(e2.port, 6380);
        assert_eq!(e2.db, Some(0));

        let e3 = parse_redis_url("redis://:onlypass@[::1]:6379").unwrap();
        assert_eq!(e3.username, None);
        assert_eq!(e3.password.as_deref(), Some("onlypass"));
        assert_eq!(e3.host, "::1");

        assert!(parse_redis_url("http://127.0.0.1:6379").is_err());
    }

    async fn read_resp_array(reader: &mut BufReader<TcpStream>) -> Option<Vec<Vec<u8>>> {
        let mut line = String::new();
        if reader.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let count: usize = line.trim().strip_prefix('*')?.parse().ok()?;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let mut len_line = String::new();
            reader.read_line(&mut len_line).await.ok()?;
            let blen: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0u8; blen];
            reader.read_exact(&mut buf).await.ok()?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await.ok()?;
            items.push(buf);
        }
        Some(items)
    }

    #[tokio::test]
    async fn redis_backend_syncs_state_between_two_guardkit_nodes() {
        let kv: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let kv_bg = kv.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let store = kv_bg.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut authed = false;
                    while let Some(args) = read_resp_array(&mut reader).await {
                        let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                        let reply: Vec<u8> = match cmd.as_str() {
                            "AUTH" => {
                                let pass = String::from_utf8_lossy(args.last().unwrap());
                                if pass == "cluster-pass" {
                                    authed = true;
                                    b"+OK\r\n".to_vec()
                                } else {
                                    b"-WRONGPASS invalid password\r\n".to_vec()
                                }
                            }
                            "SELECT" => b"+OK\r\n".to_vec(),
                            "GET" if authed => {
                                let k = String::from_utf8_lossy(&args[1]).into_owned();
                                match store.lock().unwrap().get(&k).cloned() {
                                    Some(v) => {
                                        let mut out = format!("${}\r\n", v.len()).into_bytes();
                                        out.extend_from_slice(&v);
                                        out.extend_from_slice(b"\r\n");
                                        out
                                    }
                                    None => b"$-1\r\n".to_vec(),
                                }
                            }
                            "SET" if authed => {
                                let k = String::from_utf8_lossy(&args[1]).into_owned();
                                store.lock().unwrap().insert(k, args[2].clone());
                                b"+OK\r\n".to_vec()
                            }
                            _ => b"-ERR unauthorized or unsupported\r\n".to_vec(),
                        };
                        if reader.get_mut().write_all(&reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let ep = parse_redis_url(&format!("redis://:cluster-pass@{addr}/1")).unwrap();

        // Node A records a labyrinth hit & grants prepaid credits
        let node_a = GuardCore::new(None);
        node_a.note_labyrinth_hit("ck:shared-bot", "seed-xyz");
        node_a.lock_paywall().add_credits("op-alpha", 42);
        sync_once(&ep, "guardkit:test", 3600, &node_a).await.unwrap();

        // Node B starts empty, pulls & merges from Redis/Valkey
        let node_b = GuardCore::new(None);
        let merged = sync_once(&ep, "guardkit:test", 3600, &node_b).await.unwrap();
        assert_eq!(merged, 1);
        assert_eq!(
            node_b.peek_session("ck:shared-bot").unwrap().labyrinth_hits,
            1
        );
        assert_eq!(node_b.lock_paywall().credits_of("op-alpha"), 42);

        // Wrong password must fail closed
        let bad_ep = parse_redis_url(&format!("redis://:wrong@{addr}/1")).unwrap();
        assert!(sync_once(&bad_ep, "guardkit:test", 3600, &node_b)
            .await
            .is_err());

        // Single-node debit (10 -> 9 -> sync -> 9) and spend-to-zero (1 -> 0 -> sync -> 0)
        let single = GuardCore::new(None);
        single.lock_paywall().add_credits("acct-debit", 10);
        single.lock_paywall().add_credits("acct-zero", 1);
        sync_once(&ep, "guardkit:single", 3600, &single)
            .await
            .unwrap();

        let r1 = single
            .lock_paywall()
            .reserve_prepaid_credit(None, Some("acct-debit"))
            .unwrap();
        single
            .lock_paywall()
            .commit_prepaid_reservation(&single.config().paywall, &r1, "/x");
        let rz = single
            .lock_paywall()
            .reserve_prepaid_credit(None, Some("acct-zero"))
            .unwrap();
        single
            .lock_paywall()
            .commit_prepaid_reservation(&single.config().paywall, &rz, "/x");
        assert_eq!(single.lock_paywall().credits_of("acct-debit"), 9);
        assert_eq!(single.lock_paywall().credits_of("acct-zero"), 0);

        sync_once(&ep, "guardkit:single", 3600, &single)
            .await
            .unwrap();
        assert_eq!(
            single.lock_paywall().credits_of("acct-debit"),
            9,
            "periodic sync must not resurrect debited credit on single node"
        );
        assert_eq!(
            single.lock_paywall().credits_of("acct-zero"),
            0,
            "periodic sync must not resurrect zeroed balance on single node"
        );

        // Staged topup aborted before commit must not bounce back on next sync
        let now = guardkit_core::now_s();
        single.lock_paywall().upsert_settlement_journal(
            guardkit_core::paywall::SettlementJournalEntry {
                claim_key: "staged-abort".into(),
                status: guardkit_core::paywall::SettlementJournalStatus::Pending,
                intent_hash: "h".into(),
                resource: "/__ghp/topup".into(),
                amount_atomic: "50000".into(),
                asset: None,
                payer: None,
                network: None,
                transaction: None,
                payment_response_b64: None,
                cached_result_body: None,
                cached_result_content_type: None,
                topup_sid: Some("acct-staged".into()),
                topup_credits: Some(5),
                delivered: false,
                created_s: now,
                updated_s: now,
                expires_s: now + 3600,
            },
        );
        assert!(single.lock_paywall().try_stage_pending_topup(
            "staged-abort",
            "p".into(),
            "eip155:8453".into(),
            None,
            "resp".into(),
            "acct-staged",
            5,
        ));
        sync_once(&ep, "guardkit:single", 3600, &single)
            .await
            .unwrap();
        single.lock_paywall().abort_staged_topup("staged-abort");
        assert_eq!(single.lock_paywall().credits_of("acct-staged"), 0);
        sync_once(&ep, "guardkit:single", 3600, &single)
            .await
            .unwrap();
        assert_eq!(single.lock_paywall().credits_of("acct-staged"), 0);

        // Startup restore into a brand-new instance recovers committed balances (9 and 0)
        let restarted = GuardCore::new(None);
        restore_from_redis(&ep, "guardkit:single", &restarted)
            .await
            .unwrap();
        assert_eq!(restarted.lock_paywall().credits_of("acct-debit"), 9);
        assert_eq!(restarted.lock_paywall().credits_of("acct-zero"), 0);
    }
}
