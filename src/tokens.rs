use std::net::IpAddr;

use hmac::{Hmac, KeyInit, Mac};
use laravel::auth::Authenticatable;
use laravel::db::{self, col, values};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{PasswordlessConfig, PasswordlessMethod};

const CHALLENGES: &str = "rust_passwordless_challenges";
const LIMITS: &str = "rust_passwordless_limits";

impl PasswordlessMethod {
    fn key(self) -> &'static str {
        match self {
            Self::MagicLink => "magic_link",
            Self::LoginCode => "login_code",
        }
    }
}

#[derive(db::FromRow)]
pub(crate) struct Challenge {
    pub account: String,
    pub digest: String,
    pub nonce: String,
    pub email: Option<String>,
}

pub(crate) fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

pub(crate) fn random_hex<const N: usize>() -> laravel::Result<String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(hex::encode(bytes))
}

pub(crate) fn random_code(config: &PasswordlessConfig) -> laravel::Result<String> {
    let alphabet = config.code_charset.as_bytes();
    let cutoff = 256 - 256 % alphabet.len();
    let mut code = String::with_capacity(config.code_length);
    while code.len() < config.code_length {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
        for byte in bytes
            .into_iter()
            .map(usize::from)
            .filter(|&byte| byte < cutoff)
        {
            code.push(char::from(alphabet[byte % alphabet.len()]));
            if code.len() == config.code_length {
                break;
            }
        }
    }
    Ok(code)
}

pub(crate) fn account<U: Authenticatable>(user: &U, email: &str) -> laravel::Result<String> {
    let identity = serde_json::to_vec(&(user.auth_id(), email))?;
    keyed_digest(b"account", &[&identity])
}

pub(crate) fn link_digest(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub(crate) fn code_digest(account: &str, nonce: &str, code: &str) -> laravel::Result<String> {
    keyed_digest(
        b"code",
        &[account.as_bytes(), nonce.as_bytes(), code.as_bytes()],
    )
}

fn keyed_digest(domain: &[u8], parts: &[&[u8]]) -> laravel::Result<String> {
    let config = laravel::config();
    let key = config
        .app
        .key
        .as_deref()
        .filter(|key| !key.is_empty())
        .ok_or_else(|| std::io::Error::other("Passwordless login requires APP_KEY"))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())
        .map_err(|_| std::io::Error::other("Invalid passwordless key"))?;
    mac.update(b"laravel-rust-passwordless\0");
    mac.update(domain);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub(crate) async fn issue(
    flow: PasswordlessMethod,
    account: &str,
    nonce: &str,
    digest: &str,
    email: Option<&str>,
    expires_at: i64,
) -> laravel::Result<()> {
    db::table(CHALLENGES)
        .upsert(
            values! { account: account, kind: flow.key(), nonce: nonce, digest: digest, email: email, expires_at: expires_at },
            ["account", "kind"],
            ["nonce", "digest", "email", "expires_at"],
        )
        .await?;
    Ok(())
}

pub(crate) async fn for_account(account: &str) -> laravel::Result<Option<Challenge>> {
    db::table(CHALLENGES)
        .filter(col("account").eq(account) & col("kind").eq(PasswordlessMethod::LoginCode.key()))
        .filter(col("expires_at").gt(now()))
        .first()
        .await
}

pub(crate) async fn for_link(token: &str) -> laravel::Result<Option<Challenge>> {
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(None);
    }
    db::table(CHALLENGES)
        .filter(
            col("digest").eq(link_digest(token))
                & col("kind").eq(PasswordlessMethod::MagicLink.key()),
        )
        .filter(col("expires_at").gt(now()))
        .first()
        .await
}

pub(crate) fn matches_code(challenge: &Challenge, code: &str) -> laravel::Result<bool> {
    let digest = code_digest(&challenge.account, &challenge.nonce, code)?;
    Ok(bool::from(
        challenge.digest.as_bytes().ct_eq(digest.as_bytes()),
    ))
}

pub(crate) async fn consume(
    flow: PasswordlessMethod,
    challenge: &Challenge,
) -> laravel::Result<bool> {
    // A resend replaces the nonce. Only the request that deletes this exact live row may log in.
    let deleted = db::table(CHALLENGES)
        .filter(col("account").eq(challenge.account.as_str()) & col("kind").eq(flow.key()))
        .filter(col("nonce").eq(challenge.nonce.as_str()) & col("expires_at").gt(now()))
        .delete()
        .await?;
    Ok(deleted == 1)
}

pub(crate) async fn throttle_send(
    flow: PasswordlessMethod,
    email: &str,
    ip: IpAddr,
    limit: i64,
) -> laravel::Result<()> {
    let ip = ip.to_canonical().to_string();
    throttle(b"send-ip", &[ip.as_bytes()], limit.saturating_mul(4), 60).await?;
    throttle(
        b"send-email",
        &[flow.key().as_bytes(), email.as_bytes()],
        limit,
        60,
    )
    .await
}

pub(crate) async fn throttle_verify(
    email: &str,
    ip: IpAddr,
    config: &PasswordlessConfig,
) -> laravel::Result<()> {
    let ip = ip.to_canonical().to_string();
    let ttl = config.ttl_minutes * 60;
    let limit = config.verify_limit;
    throttle(b"verify-ip", &[ip.as_bytes()], limit.saturating_mul(4), ttl).await?;
    throttle(b"verify-email", &[email.as_bytes()], limit, ttl).await
}

async fn throttle(
    domain: &[u8],
    identity: &[&[u8]],
    limit: i64,
    seconds: i64,
) -> laravel::Result<()> {
    let bucket = keyed_digest(domain, identity)?;
    let now = now();
    let expires_at = now + seconds;
    let table = db::table(LIMITS);
    table
        .insert_or_ignore(
            values! { bucket: bucket.as_str(), attempts: 0_i64, expires_at: expires_at },
        )
        .await?;
    let window = table.filter(col("bucket").eq(bucket.as_str()));
    window
        .clone()
        .filter(col("expires_at").le(now))
        .update(values! { attempts: 0_i64, expires_at: expires_at })
        .await?;

    let reserved = window
        .filter(col("expires_at").gt(now) & col("attempts").lt(limit))
        .increment("attempts", 1)
        .await?;
    if reserved == 0 {
        return Err(laravel::abort_with(
            429,
            "Too many requests. Please try again later.",
        ));
    }
    Ok(())
}

pub(crate) async fn purge_expired() -> laravel::Result<u64> {
    let now = now();
    let challenges = db::table(CHALLENGES)
        .filter(col("expires_at").le(now))
        .delete()
        .await?;
    let limits = db::table(LIMITS)
        .filter(col("expires_at").le(now))
        .delete()
        .await?;
    Ok(challenges + limits)
}
