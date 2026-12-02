use laravel::prelude::*;
use serde::Serialize;

#[cfg(feature = "inertia")]
use crate::PasswordlessConfig;
use crate::private_response;

pub(crate) enum Page {
    MagicLinkRequest,
    MagicLinkSent,
    MagicLinkConfirm,
    LoginCodeRequest,
    LoginCodeVerify,
}

#[derive(Serialize)]
struct Props<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
}

impl Page {
    pub(crate) fn render(self, action: Option<&str>, email: Option<&str>) -> Response {
        let props = Props { action, email };
        #[cfg(feature = "inertia")]
        if laravel::config().section::<PasswordlessConfig>().inertia {
            // The confirmation page includes the signed URL in its form action.
            let encrypt_history = matches!(self, Self::MagicLinkConfirm);
            let page = laravel::inertia::render(self.component(), props);
            return if encrypt_history {
                private_response(page.encrypt_history(true))
            } else {
                private_response(page)
            };
        }

        let template = match self {
            Self::MagicLinkRequest => "passwordless::magic-link",
            Self::MagicLinkSent => "passwordless::magic-link-sent",
            Self::MagicLinkConfirm => "passwordless::magic-link-confirm",
            Self::LoginCodeRequest => "passwordless::login-code",
            Self::LoginCodeVerify => "passwordless::login-code-verify",
        };
        private_response(view(template, props))
    }

    #[cfg(feature = "inertia")]
    fn component(&self) -> &'static str {
        match self {
            Self::MagicLinkRequest => "Auth/MagicLinkRequest",
            Self::MagicLinkSent => "Auth/MagicLinkSent",
            Self::MagicLinkConfirm => "Auth/MagicLinkConfirm",
            Self::LoginCodeRequest => "Auth/LoginCodeRequest",
            Self::LoginCodeVerify => "Auth/LoginCodeVerify",
        }
    }
}

pub(crate) fn redirect_after_auth(path: &str) -> laravel::Result<Response> {
    #[cfg(feature = "inertia")]
    if laravel::config().section::<PasswordlessConfig>().inertia {
        // The host app's destination can be a standard HTML page.
        return Ok(private_response(laravel::inertia::location(path)?));
    }

    Ok(private_response(Redirect::to(path)))
}
