use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use laravel::console::{Console, clap, command};
use laravel::embed::Embedded;

const VIEWS: Embedded = laravel::embed!("resources/views");
const INERTIA: Embedded = laravel::embed!("resources/inertia");

const VIEW_FILES: &[&str] = &[
    "layout.html",
    "magic-link.html",
    "magic-link-sent.html",
    "magic-link-confirm.html",
    "login-code.html",
    "login-code-verify.html",
    "emails/magic-link.html",
    "emails/login-code.html",
];

const COMPONENTS: &[&str] = &[
    "MagicLinkRequest",
    "MagicLinkSent",
    "MagicLinkConfirm",
    "LoginCodeRequest",
    "LoginCodeVerify",
];

#[derive(Clone, Copy, clap::ValueEnum)]
enum Framework {
    React,
    Vue,
    Svelte,
}

impl Framework {
    fn source(self) -> (&'static str, &'static str) {
        match self {
            Self::React => ("react", "tsx"),
            Self::Vue => ("vue", "vue"),
            Self::Svelte => ("svelte", "svelte"),
        }
    }
}

/// Copy the MiniJinja pages and email templates into the application for customization.
#[command("passwordless:install-views")]
async fn install_views(#[arg(long)] force: bool, console: &mut Console) -> laravel::Result<()> {
    let destination = laravel::config()
        .app
        .resource_path("views/vendor/passwordless");
    for file in VIEW_FILES {
        install(VIEWS, file, &destination.join(file), force, console)?;
    }
    Ok(())
}

/// Copy passwordless Inertia pages for the chosen frontend adapter.
#[command("passwordless:install-inertia")]
async fn install_inertia(
    #[arg(long, value_enum)] framework: Framework,
    #[arg(long)] force: bool,
    console: &mut Console,
) -> laravel::Result<()> {
    let destination = laravel::config().app.resource_path("js/pages/Auth");
    let (adapter, extension) = framework.source();
    for component in COMPONENTS {
        let file = format!("{component}.{extension}");
        install(
            INERTIA,
            &format!("{adapter}/{file}"),
            &destination.join(&file),
            force,
            console,
        )?;
    }
    Ok(())
}

fn install(
    assets: Embedded,
    source: &str,
    destination: &Path,
    force: bool,
    console: &mut Console,
) -> io::Result<()> {
    let contents = assets.get(source).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("Missing bundled template {source}"),
        )
    })?;
    fs::create_dir_all(
        destination
            .parent()
            .expect("template destination has a parent"),
    )?;
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    match options.open(destination) {
        Ok(mut file) => {
            file.write_all(contents)?;
            console.line(format!("Published {}", destination.display()));
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && !force => {
            console.line(format!(
                "Skipped {} (already exists)",
                destination.display()
            ));
        }
        Err(error) => return Err(error),
    }
    Ok(())
}
