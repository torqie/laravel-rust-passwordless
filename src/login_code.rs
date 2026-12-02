//! Email a short login code and redeem it through the application's session guard.

use laravel::auth::{Auth, Authenticatable};
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::validation::{InvalidInput, ValidRequest};

use crate::{
    Accounts, EmailForm, PasswordlessConfig, PasswordlessMethod, UserAuthenticatedPasswordlessly,
    deliver, dispatch, path, private_response, tokens,
};

use crate::pages::{Page, redirect_after_auth};

const EMAIL_SESSION_KEY: &str = "passwordless.email";

#[laravel::input]
#[validate(anyone)]
pub(crate) struct VerifyForm {
    #[transform(lowercase)]
    #[validate(required, email, max_length(254))]
    email: String,
    #[validate(required)]
    code: Password,
}

pub async fn request() -> Response {
    Page::LoginCodeRequest.render(Some(&path("code")), None)
}

pub async fn verify(session: Session) -> Response {
    let email = session.get::<String>(EMAIL_SESSION_KEY).unwrap_or_default();
    Page::LoginCodeVerify.render(Some(&path("code/verify")), Some(&email))
}

pub(crate) async fn send<U: Authenticatable>(
    session: Session,
    accounts: Inject<Accounts<U>>,
    input: ValidRequest<EmailForm>,
) -> laravel::Result<Response> {
    let config = laravel::config();
    let settings = config.section::<PasswordlessConfig>();
    let email = &input.email;
    tokens::throttle_send(
        PasswordlessMethod::LoginCode,
        email,
        input.request().ip(),
        settings.send_limit,
    )
    .await?;

    if let Some(user) = accounts.find(email).await? {
        let code = generate_for(&user, email).await?;
        deliver(
            user,
            PasswordlessMethod::LoginCode,
            email,
            "Your sign-in code",
            format!(
                "Your sign-in code is: {code}\n\nIt expires in {} minutes.",
                settings.ttl_minutes
            ),
            view(
                "passwordless::emails.login-code",
                data! { code, ttl => settings.ttl_minutes },
            ),
        )
        .await;
    }

    if settings.api_only {
        return Ok(private_response("".with_status(StatusCode::ACCEPTED)));
    }

    session.flash(EMAIL_SESSION_KEY, email);
    Ok(private_response(Redirect::to(path("code/verify"))))
}

/// Issues a new code for a known user. The caller owns authorization, rate limiting and delivery.
/// Pass the email the configured resolver uses for this user.
pub async fn generate_for<U: Authenticatable>(user: &U, email: &str) -> laravel::Result<String> {
    let config = laravel::config();
    let settings = config.section::<PasswordlessConfig>();
    if !settings.login_codes {
        return Err(std::io::Error::other("Passwordless login codes are disabled").into());
    }

    let email = email.trim().to_lowercase();
    let code = tokens::random_code(settings)?;
    let nonce = tokens::random_hex::<16>()?;
    let account = tokens::account(user, &email)?;
    let digest = tokens::code_digest(&account, &nonce, &code)?;
    tokens::issue(
        PasswordlessMethod::LoginCode,
        &account,
        &nonce,
        &digest,
        None,
        tokens::now() + settings.ttl_minutes * 60,
    )
    .await?;
    Ok(code)
}

pub(crate) async fn authenticate<U: Authenticatable>(
    auth: Auth<U>,
    accounts: Inject<Accounts<U>>,
    input: ValidRequest<VerifyForm>,
) -> laravel::Result<Response> {
    let config = laravel::config();
    let settings = config.section::<PasswordlessConfig>();
    let email = &input.email;
    let invalid = || InvalidInput::new().with("code", "The code is incorrect or has expired.");
    tokens::throttle_verify(email, input.request().ip(), settings).await?;

    let Some(user) = accounts.find(email).await? else {
        return Err(invalid().into());
    };
    let account = tokens::account(&user, email)?;
    let Some(challenge) = tokens::for_account(&account).await? else {
        return Err(invalid().into());
    };
    let code = input.code.as_str();
    if code.len() != settings.code_length
        || !tokens::matches_code(&challenge, code)?
        || !tokens::consume(PasswordlessMethod::LoginCode, &challenge).await?
    {
        return Err(invalid().into());
    }

    auth.login(&user).remember(settings.remember).await?;
    dispatch(UserAuthenticatedPasswordlessly {
        user,
        method: PasswordlessMethod::LoginCode,
    })
    .await;
    if settings.api_only {
        return Ok(private_response("".with_status(StatusCode::NO_CONTENT)));
    }

    redirect_after_auth(&settings.after_login)
}
