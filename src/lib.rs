use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::auth::Authenticatable;
use laravel::config::{Config, Env, Section};
use laravel::console::{Console, command};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::prelude::*;

pub mod login_code;
pub mod magic_link;
mod pages;
mod templates;
mod tokens;

/// The credential used for a passwordless sign-in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasswordlessMethod {
    MagicLink,
    LoginCode,
}

/// Dispatched after Laravel's mailer accepts a passwordless message.
pub struct ChallengeSent<U> {
    pub user: U,
    pub method: PasswordlessMethod,
}

/// Dispatched after a credential has been redeemed and the session has been authenticated.
pub struct UserAuthenticatedPasswordlessly<U> {
    pub user: U,
    pub method: PasswordlessMethod,
}

type Lookup<U> = dyn Fn(String) -> Pin<Box<dyn Future<Output = laravel::Result<Option<U>>> + Send>>
    + Send
    + Sync;

#[derive(Clone, Section)]
pub struct PasswordlessConfig {
    #[env("PASSWORDLESS_INERTIA", default = false)]
    pub inertia: bool,
    #[env("PASSWORDLESS_API_ONLY", default = false)]
    pub api_only: bool,
    #[env("PASSWORDLESS_FRONTEND_CALLBACK_URL", default = "")]
    pub frontend_callback_url: String,
    #[env("PASSWORDLESS_MAGIC_LINKS", default = true)]
    pub magic_links: bool,
    #[env("PASSWORDLESS_LOGIN_CODES", default = true)]
    pub login_codes: bool,
    #[env("PASSWORDLESS_TTL", default = 15)]
    pub ttl_minutes: i64,
    #[env("PASSWORDLESS_CODE_LENGTH", default = 6)]
    pub code_length: usize,
    #[env("PASSWORDLESS_CODE_CHARSET", default = "0123456789")]
    pub code_charset: String,
    #[env("PASSWORDLESS_RATE_LIMIT_SEND", default = 5)]
    pub send_limit: i64,
    #[env("PASSWORDLESS_RATE_LIMIT_VERIFY", default = 5)]
    pub verify_limit: i64,
    #[env("PASSWORDLESS_REMEMBER", default = false)]
    pub remember: bool,
    #[env("PASSWORDLESS_REDIRECT_AFTER_LOGIN", default = "/dashboard")]
    pub after_login: String,
    #[env("PASSWORDLESS_REDIRECT_INVALID", default = "/login")]
    pub invalid_token: String,
    #[env("PASSWORDLESS_ROUTE_PREFIX", default = "auth")]
    pub route_prefix: String,
}

/// Registers passwordless login for the user type used by the application's session guard.
pub struct PasswordlessServiceProvider<U> {
    lookup: Arc<Lookup<U>>,
}

impl<U: Authenticatable> PasswordlessServiceProvider<U> {
    /// The resolver receives a trimmed, lowercase email and returns an account eligible to log in
    /// at that address. It is also called during verification and should perform a lookup only.
    pub fn new<F, Fut>(lookup: F) -> Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<U>>> + Send + 'static,
    {
        Self {
            lookup: Arc::new(move |email| Box::pin(lookup(email))),
        }
    }
}

impl<U: Authenticatable> ServiceProvider for PasswordlessServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<PasswordlessConfig>().clone();
        app.instance(Accounts(self.lookup.clone()));
        app.views()
            .namespace("passwordless", laravel::embed!("resources/views"));
        app.migrations()
            .add(laravel::db::migrations!("database/migrations"));
        app.discover(env!("CARGO_CRATE_NAME"));
        app.routing().web(move |routes| {
            routes.prefix(&config.route_prefix).group(|routes| {
                if config.api_only {
                    routes.get("/csrf", csrf);
                }
                if config.magic_links {
                    routes.post("/magic-link", magic_link::send::<U>);
                    if config.api_only {
                        routes.post("/magic-link/{token}", magic_link::authenticate_api::<U>);
                    } else {
                        routes.get("/magic-link", magic_link::request);
                        routes.get("/magic-link/sent", magic_link::sent);
                        routes.get("/magic-link/{token}", magic_link::confirm::<U>);
                        routes.post("/magic-link/{token}", magic_link::authenticate::<U>);
                    }
                }
                if config.login_codes {
                    routes.post("/code", login_code::send::<U>);
                    routes.post("/code/verify", login_code::authenticate::<U>);
                    if !config.api_only {
                        routes.get("/code", login_code::request);
                        routes.get("/code/verify", login_code::verify);
                    }
                }
            });
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<PasswordlessConfig>();
        if !config.api_only && config.inertia && !cfg!(feature = "inertia") {
            return Err(std::io::Error::other(
                "PASSWORDLESS_INERTIA requires the crate's inertia Cargo feature",
            )
            .into());
        }
        let charset = config.code_charset.as_bytes();
        let mut symbols = charset.to_vec();
        symbols.sort_unstable();
        symbols.dedup();
        let valid_code = (6..=32).contains(&config.code_length)
            && symbols.len() == charset.len()
            && charset.iter().all(u8::is_ascii_alphanumeric)
            && symbols.len().saturating_pow(config.code_length as u32) >= 1_000_000;

        if !(1..=60).contains(&config.ttl_minutes)
            || config.send_limit < 1
            || config.verify_limit < 1
            || (config.login_codes && !valid_code)
            || !local_path(&config.after_login)
            || !local_path(&config.invalid_token)
            || !config.route_prefix.split('/').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            })
        {
            return Err(std::io::Error::other("Invalid passwordless configuration").into());
        }
        if config.magic_links {
            magic_link::app_origin(&app.config().app.url)?;
            if config.api_only {
                magic_link::frontend_callback(&config.frontend_callback_url)?;
            }
        }
        Ok(())
    }
}

struct Accounts<U>(Arc<Lookup<U>>);

impl<U> Accounts<U> {
    async fn find(&self, email: &str) -> laravel::Result<Option<U>> {
        (self.0)(email.to_owned()).await
    }
}

#[laravel::input]
#[validate(anyone)]
pub(crate) struct EmailForm {
    #[transform(lowercase)]
    #[validate(required, email, max_length(254))]
    email: String,
}

fn path(suffix: &str) -> String {
    let config = laravel::config();
    format!(
        "/{}/{}",
        config.section::<PasswordlessConfig>().route_prefix,
        suffix
    )
}

fn local_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
}

fn private_response(response: impl IntoResponse) -> Response {
    response
        .with_header("cache-control", "no-store")
        .with_header("referrer-policy", "no-referrer")
}

async fn csrf(session: Session) -> Response {
    private_response(Json(serde_json::json!({ "token": session.token() })))
}

async fn deliver<U: Authenticatable>(
    user: U,
    method: PasswordlessMethod,
    email: &str,
    subject: &str,
    body: String,
    html: laravel::view::View,
) {
    let message = laravel::mail::Message::new()
        .subject(subject)
        .text(body)
        .html(html);
    if laravel::mail::to(email).send(message).await.is_err() {
        tracing::warn!("Passwordless email delivery failed");
    } else {
        dispatch(ChallengeSent { user, method }).await;
    }
}

async fn dispatch(event: impl Send + Sync + 'static) {
    if laravel::event::dispatch(event).await.is_err() {
        tracing::warn!("Passwordless event listener failed");
    }
}

/// Removes expired challenges and rate-limit windows, returning the number of rows deleted.
pub async fn purge_expired() -> laravel::Result<u64> {
    tokens::purge_expired().await
}

/// Remove expired passwordless login challenges and rate-limit windows.
#[command("passwordless:purge")]
async fn purge(console: &mut Console) -> laravel::Result<()> {
    let count = purge_expired().await?;
    console.line(format!("Removed {count} expired passwordless records."));
    Ok(())
}
