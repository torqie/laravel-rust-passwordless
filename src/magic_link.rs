//! Email a signed login link with automatic redemption in the requesting session.

use laravel::auth::{Auth, Authenticatable};
use laravel::prelude::*;
use laravel::validation::{InvalidInput, ValidRequest};
use url::{Origin, Url};

use crate::{
    Accounts, EmailForm, PasswordlessConfig, PasswordlessMethod, UserAuthenticatedPasswordlessly,
    deliver, dispatch, path, private_response, tokens,
};

use crate::pages::{Page, redirect_after_auth};

const REQUESTED_LINK: &str = "passwordless.magic_link";

pub async fn request() -> Response {
    Page::MagicLinkRequest.render(Some(&path("magic-link")), None)
}

pub async fn sent() -> Response {
    Page::MagicLinkSent.render(None, None)
}

pub(crate) async fn send<U: Authenticatable>(
    session: Session,
    accounts: Inject<Accounts<U>>,
    input: ValidRequest<EmailForm>,
) -> laravel::Result<Response> {
    let config = laravel::config();
    let settings = config.section::<PasswordlessConfig>();
    let email = &input.email;
    let origin = Url::parse(&input.request().url())?.origin();
    if origin != app_origin(&config.app.url)? {
        return Err(laravel::abort(400));
    }

    tokens::throttle_send(
        PasswordlessMethod::MagicLink,
        email,
        input.request().ip(),
        settings.send_limit,
    )
    .await?;

    if let Some(user) = accounts.find(email).await? {
        let (link, digest) = issue_for(&user, email).await?;
        if !settings.api_only {
            session.put(REQUESTED_LINK, digest);
        }
        deliver(
            user,
            PasswordlessMethod::MagicLink,
            email,
            "Your sign-in link",
            format!(
                "Open this link to sign in:\n\n{link}\n\nIt expires in {} minutes.",
                settings.ttl_minutes
            ),
            view(
                "passwordless::emails.magic-link",
                data! { link, ttl => settings.ttl_minutes },
            ),
        )
        .await;
    }

    if settings.api_only {
        return Ok(private_response("".with_status(StatusCode::ACCEPTED)));
    }

    Ok(private_response(Redirect::to(path("magic-link/sent"))))
}

/// Issues a new signed link for a known user. The caller owns authorization, rate limiting
/// and delivery. Pass the email the configured resolver uses for this user.
pub async fn generate_for<U: Authenticatable>(user: &U, email: &str) -> laravel::Result<String> {
    issue_for(user, email).await.map(|(link, _)| link)
}

async fn issue_for<U: Authenticatable>(user: &U, email: &str) -> laravel::Result<(String, String)> {
    let config = laravel::config();
    let settings = config.section::<PasswordlessConfig>();
    if !settings.magic_links {
        return Err(std::io::Error::other("Passwordless magic links are disabled").into());
    }

    let email = email.trim().to_lowercase();
    let token = tokens::random_hex::<32>()?;
    let ttl = settings.ttl_minutes.minutes();
    let link = if settings.api_only {
        laravel::url::temporary_signed_route(authenticate_api::<U>, ttl, &token)?
    } else {
        laravel::url::temporary_signed_route(confirm::<U>, ttl, &token)?
    };
    if Url::parse(&link)?.origin() != app_origin(&config.app.url)? {
        return Err(laravel::abort(400));
    }
    let link = if settings.api_only {
        let mut callback = frontend_callback(&settings.frontend_callback_url)?;
        let fragment = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("passwordless", &link)
            .finish();
        callback.set_fragment(Some(&fragment));
        callback.into()
    } else {
        link
    };
    let account = tokens::account(user, &email)?;
    let nonce = tokens::random_hex::<16>()?;
    let digest = tokens::link_digest(&token);
    tokens::issue(
        PasswordlessMethod::MagicLink,
        &account,
        &nonce,
        &digest,
        Some(&email),
        tokens::now() + settings.ttl_minutes * 60,
    )
    .await?;
    Ok((link, digest))
}

pub(crate) async fn confirm<U: Authenticatable>(
    auth: Auth<U>,
    accounts: Inject<Accounts<U>>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let Some(token) = signed_token(&request) else {
        return invalid_link();
    };

    // Only the browser that made the CSRF-protected send request can redeem on GET.
    if request.method() == laravel::http::Method::GET
        && request.header("sec-purpose").is_none()
        && request.header("purpose").is_none()
        && session.get::<String>(REQUESTED_LINK).as_deref() == Some(&tokens::link_digest(token))
    {
        session.forget(REQUESTED_LINK);
        return redeem(auth, &accounts, token, None).await;
    }

    let action = request
        .uri()
        .path_and_query()
        .map(|uri| uri.as_str())
        .unwrap_or("/");
    Ok(Page::MagicLinkConfirm.render(Some(action), None))
}

pub(crate) async fn authenticate<U: Authenticatable>(
    auth: Auth<U>,
    accounts: Inject<Accounts<U>>,
    request: Request,
) -> laravel::Result<Response> {
    let Some(token) = signed_token(&request) else {
        return invalid_link();
    };

    redeem(auth, &accounts, token, None).await
}

pub(crate) async fn authenticate_api<U: Authenticatable>(
    auth: Auth<U>,
    accounts: Inject<Accounts<U>>,
    input: ValidRequest<EmailForm>,
) -> laravel::Result<Response> {
    let Some(token) = signed_token(input.request()) else {
        return invalid_link();
    };

    redeem(auth, &accounts, token, Some(&input.email)).await
}

fn signed_token(request: &Request) -> Option<&str> {
    request
        .route("token")
        .filter(|_| request.has_valid_signature())
}

fn invalid_link() -> laravel::Result<Response> {
    let config = laravel::config();
    let settings = config.section::<PasswordlessConfig>();
    if settings.api_only {
        return Err(InvalidInput::new()
            .with("token", "This magic link is invalid or has expired.")
            .into());
    }

    redirect_after_auth(&settings.invalid_token)
}

async fn redeem<U: Authenticatable>(
    auth: Auth<U>,
    accounts: &Accounts<U>,
    token: &str,
    submitted_email: Option<&str>,
) -> laravel::Result<Response> {
    let Some(challenge) = tokens::for_link(token).await? else {
        return invalid_link();
    };
    let Some(email) = challenge.email.as_deref() else {
        return invalid_link();
    };
    if submitted_email.is_some_and(|submitted| submitted != email) {
        return invalid_link();
    }
    let Some(user) = accounts.find(email).await? else {
        return invalid_link();
    };
    if tokens::account(&user, email)? != challenge.account
        || !tokens::consume(PasswordlessMethod::MagicLink, &challenge).await?
    {
        return invalid_link();
    }

    let config = laravel::config();
    let settings = config.section::<PasswordlessConfig>();
    auth.login(&user).remember(settings.remember).await?;
    dispatch(UserAuthenticatedPasswordlessly {
        user,
        method: PasswordlessMethod::MagicLink,
    })
    .await;
    if settings.api_only {
        return Ok(private_response("".with_status(StatusCode::NO_CONTENT)));
    }

    redirect_after_auth(&settings.after_login)
}

pub(crate) fn frontend_callback(value: &str) -> laravel::Result<Url> {
    let url = Url::parse(value)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(std::io::Error::other(
            "PASSWORDLESS_FRONTEND_CALLBACK_URL must be an HTTP(S) URL without credentials or a fragment",
        )
        .into());
    }
    Ok(url)
}

pub(crate) fn app_origin(value: &str) -> laravel::Result<Origin> {
    let url = Url::parse(value)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(std::io::Error::other(
            "APP_URL must be a bare HTTP(S) origin for passwordless magic links",
        )
        .into());
    }
    Ok(url.origin())
}
