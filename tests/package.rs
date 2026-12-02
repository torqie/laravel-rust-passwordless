use laravel::auth::{Authenticatable, Authenticated, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::mail::{self, Message};
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel_rust_passwordless::{
    ChallengeSent, PasswordlessServiceProvider, UserAuthenticatedPasswordlessly,
};

#[model]
#[derive(Authenticatable)]
struct User {
    id: i64,
    email: String,
    #[serde(skip)]
    password: Option<PasswordHash>,
    #[serde(skip)]
    remember_token: Option<RememberToken>,
}

const EMAIL: &str = "person@example.com";

async fn dashboard(user: Authenticated<User>) -> String {
    user.email.clone()
}

fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", "https://example.test"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("SESSION_DRIVER", "memory"),
            ("MAIL_MAILER", "log"),
            ("MAIL_FROM_ADDRESS", "signin@example.test"),
        ])
        .with_migrations(laravel::db::migrations!("tests/migrations"))
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_providers(|providers| {
            providers.add(PasswordlessServiceProvider::new(|email| async move {
                User::query().filter(User::email.eq(email)).first().await
            }));
        })
        .with_routing(|routing, _| {
            routing.web(|routes| {
                routes.get("/dashboard", dashboard);
            });
        })
        .refresh_database()
}

fn create() -> Application {
    configure().create()
}

fn api_app() -> Application {
    configure()
        .with_envs([
            ("PASSWORDLESS_API_ONLY", "true"),
            (
                "PASSWORDLESS_FRONTEND_CALLBACK_URL",
                "https://example.test/sign-in/confirm",
            ),
        ])
        .create()
}

async fn user() -> User {
    create!(User { email: EMAIL }).await.unwrap()
}

#[laravel::test(app = api_app)]
async fn api_code_flow_uses_json_and_session_cookies(app: Application) {
    let user = user().await;
    let mail = mail::fake();
    app.get("/auth/code").await.assert_status(405);
    let csrf = app.get("/auth/csrf").await;
    csrf.assert_ok().assert_header("cache-control", "no-store");
    let csrf_body = csrf.json();
    let token = csrf_body["token"].as_str().unwrap();

    app.post("/auth/code")
        .json(json!({ "email": "unknown@example.test" }))
        .await
        .assert_status(202);
    assert!(mail.sent::<Message>().is_empty());
    app.post("/auth/code")
        .with_cookies_from(&csrf)
        .header("sec-fetch-site", "same-site")
        .header("x-csrf-token", token)
        .json(json!({ "email": EMAIL }))
        .await
        .assert_status(202);
    let messages = mail.sent::<Message>();
    let code = messages[0]
        .text()
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap();

    let signed_in = app
        .post("/auth/code/verify")
        .with_cookies_from(&csrf)
        .json(json!({ "email": EMAIL, "code": code }))
        .await;
    signed_in.assert_status(204).assert_authenticated_as(&user);
    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok();
    app.post("/auth/code/verify")
        .json(json!({ "email": EMAIL, "code": code }))
        .await
        .assert_status(422)
        .assert_guest();
}

#[laravel::test(app = api_app)]
async fn api_magic_link_requires_post_and_matching_email(app: Application) {
    let user = user().await;
    let mail = mail::fake();
    app.post("/auth/magic-link")
        .json(json!({ "email": EMAIL }))
        .await
        .assert_status(202);
    let messages = mail.sent::<Message>();
    let callback = messages[0].text().unwrap().lines().nth(2).unwrap();
    let (page, fragment) = callback.split_once('#').unwrap();
    assert_eq!(page, "https://example.test/sign-in/confirm");
    let (key, endpoint) = url::form_urlencoded::parse(fragment.as_bytes())
        .next()
        .unwrap();
    assert_eq!(key, "passwordless");

    app.get(endpoint.as_ref()).await.assert_status(405);
    app.post(endpoint.as_ref())
        .header("sec-fetch-site", "same-site")
        .json(json!({ "email": EMAIL }))
        .await
        .assert_status(419)
        .assert_guest();
    app.post(endpoint.as_ref())
        .json(json!({ "email": "other@example.test" }))
        .await
        .assert_status(422)
        .assert_guest();
    app.post(format!("{endpoint}&extra=1"))
        .json(json!({ "email": EMAIL }))
        .await
        .assert_status(422)
        .assert_guest();
    app.post(endpoint.as_ref())
        .json(json!({ "email": EMAIL }))
        .await
        .assert_status(204)
        .assert_authenticated_as(&user);
    app.post(endpoint.as_ref())
        .json(json!({ "email": EMAIL }))
        .await
        .assert_status(422)
        .assert_guest();
}

#[laravel::test(app = create)]
async fn magic_link_opened_in_another_session_requires_confirmation(app: Application) {
    let user = user().await;
    let mail = mail::fake();
    let events = laravel::event::fake();

    app.get("/auth/magic-link")
        .await
        .assert_ok()
        .assert_see("Email me a sign-in link");

    app.post("/auth/magic-link")
        .form([("email", EMAIL)])
        .await
        .assert_redirect_to("/auth/magic-link/sent");

    let messages = mail.sent::<Message>();
    let link = messages[0].text().unwrap().lines().nth(2).unwrap();
    assert!(link.starts_with("https://example.test/auth/magic-link/"));

    let preview = app.get(link).await;
    preview
        .assert_ok()
        .assert_guest()
        .assert_header("referrer-policy", "no-referrer")
        .assert_see("Confirm sign-in");
    app.get(format!("{link}&unexpected=1"))
        .await
        .assert_redirect_to("/login");

    app.post(link)
        .with_cookies_from(&preview)
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_status(419)
        .assert_guest();

    let signed_in = app.post(link).with_cookies_from(&preview).await;
    signed_in
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user);
    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see(EMAIL);
    app.post(link)
        .await
        .assert_redirect_to("/login")
        .assert_guest();
    events.assert_dispatched_times::<ChallengeSent<User>>(1);
    events.assert_dispatched_times::<UserAuthenticatedPasswordlessly<User>>(1);
}

#[laravel::test(app = create)]
async fn magic_link_signs_in_the_requesting_browser_on_navigation(app: Application) {
    let user = user().await;
    let mail = mail::fake();
    let sent = app.post("/auth/magic-link").form([("email", EMAIL)]).await;
    sent.assert_redirect_to("/auth/magic-link/sent");

    let messages = mail.sent::<Message>();
    let link = messages[0].text().unwrap().lines().nth(2).unwrap();

    app.request(laravel::http::Method::HEAD, link)
        .with_cookies_from(&sent)
        .await
        .assert_ok()
        .assert_guest();
    app.get(link)
        .with_cookies_from(&sent)
        .header("sec-purpose", "prefetch")
        .await
        .assert_ok()
        .assert_guest();

    let signed_in = app.get(link).with_cookies_from(&sent).await;
    signed_in
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user);
    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see(EMAIL);
    app.post(link)
        .await
        .assert_redirect_to("/login")
        .assert_guest();
}

#[laravel::test(app = create)]
async fn login_code_uses_the_session_guard_and_cannot_be_replayed(app: Application) {
    let user = user().await;
    let mail = mail::fake();

    app.get("/auth/code")
        .await
        .assert_ok()
        .assert_see("Email me a sign-in code");
    let send = app.post("/auth/code").form([("email", EMAIL)]).await;
    send.assert_redirect_to("/auth/code/verify");
    app.get("/auth/code/verify")
        .with_cookies_from(&send)
        .await
        .assert_ok()
        .assert_see(EMAIL);
    let messages = mail.sent::<Message>();
    let code = messages[0]
        .text()
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .strip_prefix("Your sign-in code is: ")
        .unwrap();
    assert_eq!(code.len(), 6);

    app.post("/auth/code/verify")
        .form([("email", EMAIL), ("code", "invalid")])
        .await
        .assert_invalid(&["code"])
        .assert_session_missing_input("code");
    app.post("/auth/code/verify")
        .json(json!({"email": EMAIL, "code": "invalid"}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["code"]);
    app.post("/auth/code/verify")
        .form([("email", EMAIL), ("code", code)])
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user);
    app.post("/auth/code/verify")
        .json(json!({"email": EMAIL, "code": code}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["code"])
        .assert_guest();
}

#[laravel::test(app = create)]
async fn unknown_emails_get_the_same_redirect_and_sends_are_throttled(app: Application) {
    let mail = mail::fake();
    for _ in 0..5 {
        app.post("/auth/code")
            .form([("email", "unknown@example.com")])
            .await
            .assert_redirect_to("/auth/code/verify");
    }
    app.post("/auth/code")
        .form([("email", "UNKNOWN@example.com")])
        .await
        .assert_status(429);
    mail.assert_nothing_sent();
}

#[laravel::test(app = create)]
async fn verification_is_throttled_across_resends_and_resets_when_the_window_expires(
    app: Application,
) {
    user().await;
    let mail = mail::fake();
    for _ in 0..5 {
        app.post("/auth/code/verify")
            .json(json!({"email": EMAIL, "code": "invalid"}))
            .await
            .assert_unprocessable();
    }
    app.post("/auth/code")
        .form([("email", EMAIL)])
        .await
        .assert_redirect_to("/auth/code/verify");
    let messages = mail.sent::<Message>();
    let code = messages[0]
        .text()
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .strip_prefix("Your sign-in code is: ")
        .unwrap();

    app.post("/auth/code/verify")
        .json(json!({"email": EMAIL, "code": code}))
        .await
        .assert_status(429);

    app.travel(16.minutes());
    app.post("/auth/code/verify")
        .json(json!({"email": EMAIL, "code": code}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["code"]);
}

#[laravel::test(app = create)]
async fn resending_a_magic_link_revokes_the_previous_link(app: Application) {
    user().await;
    let mail = mail::fake();
    for _ in 0..2 {
        app.post("/auth/magic-link")
            .form([("email", EMAIL)])
            .await
            .assert_redirect_to("/auth/magic-link/sent");
    }
    let messages = mail.sent::<Message>();
    let previous = messages[0].text().unwrap().lines().nth(2).unwrap();
    let current = messages[1].text().unwrap().lines().nth(2).unwrap();

    app.post(previous).await.assert_redirect_to("/login");
    app.travel(16.minutes());
    app.post(current).await.assert_redirect_to("/login");
    app.command("passwordless:purge").await.assert_successful();
}

fn codes_only() -> Application {
    configure()
        .with_envs([
            ("PASSWORDLESS_MAGIC_LINKS", "false"),
            ("PASSWORDLESS_ROUTE_PREFIX", "signin"),
        ])
        .create()
}

#[laravel::test(app = codes_only)]
async fn a_host_app_can_choose_its_flows_and_prefix(app: Application) {
    app.get("/signin/code").await.assert_ok();
    app.get("/signin/magic-link").await.assert_not_found();
    app.get("/auth/code").await.assert_not_found();
}

#[laravel::test(app = create)]
async fn simultaneous_submissions_redeem_only_one_session(app: Application) {
    let user = user().await;
    let code = laravel_rust_passwordless::login_code::generate_for(&user, EMAIL)
        .await
        .unwrap();

    let first = app
        .post("/auth/code/verify")
        .json(json!({"email": EMAIL, "code": code}));
    let second = app
        .post("/auth/code/verify")
        .json(json!({"email": EMAIL, "code": code}));
    let (first, second) = tokio::join!(first, second);
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [302, 422]);
}
