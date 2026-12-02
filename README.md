# Laravel Rust Passwordless

Email existing users one-time sign-in links or short login codes. The crate registers both flows through a Laravel Rust service provider and signs users in with the host application's session guard. This release was tested against Laravel Rust 0.1.4.

For a standalone Vue, React, or Svelte frontend, see the [JSON API and frontend setup](https://github.com/torqie/laravel-passwordless/tree/main/frontend#readme).

## JSON API mode

Starting with version 0.2.0, a standalone browser frontend can use the same Laravel session guard with JSON endpoints. Enable it on the backend and set the frontend route that will handle emailed magic links.

```dotenv
PASSWORDLESS_API_ONLY=true
PASSWORDLESS_FRONTEND_CALLBACK_URL=https://example.com/sign-in/confirm
```

The backend serves a session CSRF token at `GET /auth/csrf`. Requests to `/auth/code` and `/auth/magic-link` accept an email address and return `202`. Send the email and code to `POST /auth/code/verify`, or send the email to the signed POST URL carried in the magic link callback fragment. Successful verification establishes the session and returns `204`. Send `Accept: application/json` and use the existing session cookie and CSRF middleware. Keep `APP_URL` set to the public origin serving the API.

Read the [official Laravel Rust Passwordless docs](https://laravelpasswordless.com/rust) for installation and both sign-in flows.

## Install in a Laravel Rust app

Install the registry release with Cargo.

```sh
cargo add laravel-rust-passwordless
```

To use a local checkout, add a path dependency to the app's `Cargo.toml` and adjust the path to match.

```toml
[dependencies]
laravel-rust-passwordless = { path = "../laravel-rust-passwordless" }
```

Keep the app's Laravel Rust database driver enabled. The included pages use Laravel's MiniJinja view engine, which is enabled by default in the framework.

In `src/app.rs`, add the provider to the existing application builder. The example assumes the starter kit's `User` model and a unique, lowercase email column.

```rust
use laravel::model;
use laravel::Application;
use laravel_rust_passwordless::PasswordlessServiceProvider;

use crate::models::User;

Application::configure()
    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>();
    })
    .with_providers(|providers| {
        providers.add(PasswordlessServiceProvider::new(|email| async move {
            User::query().filter(User::email.eq(email)).first().await
        }));
    })
```

If your app already registers a session guard, add only the provider and use the same user type as that guard. The resolver is called at issuance and redemption, so apply the same account eligibility rules both times. It receives a lowercase email and should return the existing user who owns that address. An unknown or ineligible email receives the same browser response as an eligible email.

Set `APP_URL` to the origin users open, such as `https://app.example.com`, and configure Laravel mail with a delivery transport. Generate an `APP_KEY` if the app needs one, then run the package migrations with the app's migrations.

```sh
cargo run -- key:generate
cargo run -- migrate
```

The package tables are separate from the PHP package's tables. Run these migrations in the Laravel Rust app. Existing users can continue to use passwords if the app keeps its password login routes.

## Sign-in routes

| Route | Purpose |
| --- | --- |
| `GET /auth/magic-link` | Show the email form |
| `POST /auth/magic-link` | Email the signed link |
| `GET /auth/magic-link/sent` | Show the generic delivery message |
| `GET /auth/magic-link/{token}` | Sign in the requesting browser or show confirmation |
| `POST /auth/magic-link/{token}` | Redeem the signed link and start a session |
| `GET /auth/code` | Show the email form |
| `POST /auth/code` | Email a login code |
| `GET /auth/code/verify` | Show the code form |
| `POST /auth/code/verify` | Verify the code and start a session |

Open a magic link in the same browser session that requested it to sign in immediately. A different browser session or a programmatically generated link displays confirmation. The package also leaves the link intact on HEAD and browser prefetch requests. Forms use the framework's web middleware and CSRF protection. Successful logins regenerate the session ID through Laravel's authentication API.

## Templates

### MiniJinja

The default server-rendered pages and HTML emails can be copied into `resources/views/vendor/passwordless/` for editing.

```sh
cargo run -- passwordless:install-views
```

Keep `{{ action }}` and `{{ csrf_field() }}` in the forms. The package supplies the configured route prefix and preserves the signed query string on the confirmation form. Email templates are under `emails/` and receive `ttl` in minutes plus either `link` or `code`.

### Inertia

For an app with Inertia v3 middleware and a working page resolver, enable the crate's `inertia` Cargo feature. Then copy the pages for your frontend adapter and set `PASSWORDLESS_INERTIA=true`.

```sh
cargo add laravel-rust-passwordless --features inertia
cargo run -- passwordless:install-inertia --framework react
```

For a local path dependency, add `features = ["inertia"]` to the dependency entry. The installer also accepts `vue` and `svelte`. It places five pages under `resources/js/pages/Auth/`. Configure your Vite resolver to load this directory with your adapter's file extension. Both install commands skip existing files unless you pass `--force`.

## Configuration

Set these in the application's environment or override the corresponding fields on `PasswordlessConfig` in `with_config`.

| Environment variable | Default | Effect |
| --- | --- | --- |
| `PASSWORDLESS_INERTIA` | `false` | Render Inertia pages with the crate feature and host middleware enabled |
| `PASSWORDLESS_MAGIC_LINKS` | `true` | Enable magic-link routes |
| `PASSWORDLESS_LOGIN_CODES` | `true` | Enable code routes |
| `PASSWORDLESS_TTL` | `15` | Credential lifetime in minutes, from 1 to 60 |
| `PASSWORDLESS_CODE_LENGTH` | `6` | Code length, from 6 to 32 |
| `PASSWORDLESS_CODE_CHARSET` | `0123456789` | Unique ASCII letters and digits, with at least one million possible codes at the configured length |
| `PASSWORDLESS_RATE_LIMIT_SEND` | `5` | Sends per email and method per minute. An IP shares a separate budget of four times this value |
| `PASSWORDLESS_RATE_LIMIT_VERIFY` | `5` | Code verification attempts per email per TTL window. An IP shares a separate budget of four times this value |
| `PASSWORDLESS_REMEMBER` | `false` | Request Laravel's remember cookie at sign-in |
| `PASSWORDLESS_REDIRECT_AFTER_LOGIN` | `/dashboard` | Local path after successful login |
| `PASSWORDLESS_REDIRECT_INVALID` | `/login` | Local path for invalid magic links |
| `PASSWORDLESS_ROUTE_PREFIX` | `auth` | Route prefix without leading or trailing slashes |

A resend replaces the previous credential for that email and method. A code resend leaves its verification budget in effect. The database stores a digest of the link token and a keyed digest of the code. Rotating `APP_KEY` invalidates outstanding credentials.

Use a consistent `APP_URL` across replicas, configure Laravel's trusted proxies so it sees the public scheme and client IP, and keep token-bearing URLs and code form bodies out of request logs. The email transport runs inline, so delivery can affect response timing. Disable link rewriting or tracking for these messages if it changes the signed URL.

## Programmatic use

`magic_link::generate_for(&user, email)` and `login_code::generate_for(&user, email)` issue credentials without sending mail. Use these from trusted application code that owns authorization, rate limiting and credential delivery. Run them in a Laravel application context. A generated link uses the configured app origin and a generated credential goes through the same redemption routes as an emailed one.

Listen for `ChallengeSent<User>` when the mail transport accepts a message and `UserAuthenticatedPasswordlessly<User>` after redemption starts a session. Both events expose the user and the passwordless method.

To remove expired challenges and rate-limit windows, run the command from the host application. It returns a count of removed records. You can also call `purge_expired().await` from application code.

```sh
cargo run -- passwordless:purge
```

## Development

Run `cargo test --locked` from this crate. The integration tests boot a Laravel application with SQLite, a session guard and fake mail. The `laravel-rust` dependency includes Markdown guides for the installed version. The starter application's agent skills cover how to locate those guides and use the framework's authentication, database, validation and testing APIs. [Laravel Rust starter skills](https://github.com/laravel/rust/tree/main/.agents/skills)

When checking a release from this crate alone, enable its `sqlite` feature so Laravel has a database driver for the build.

```sh
cargo publish --dry-run --locked --features sqlite
```
