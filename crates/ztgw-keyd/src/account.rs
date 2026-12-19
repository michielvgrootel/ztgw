//! ACME account keys: load, create, and persist.

use std::path::Path;

use instant_acme::{Account, AccountCredentials, NewAccount};

use crate::error::{Error, Result};

/// The filename the account key is stored under.
pub const ACCOUNT_FILE: &str = "account.json";

/// Load an existing account, or create one and persist it.
///
/// The account key is the credential that identifies this operator to the CA.
/// Losing it means a new account and a fresh rate-limit budget; leaking it means
/// someone can request certificates on the operator's behalf. It is therefore
/// written with owner-only permissions.
pub async fn load_or_create(dir: &Path, directory_url: &str, contact: &str) -> Result<Account> {
    let path = dir.join(ACCOUNT_FILE);
    let credentials = if path.exists() {
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Io {
            action: "read",
            path: path.display().to_string(),
            source,
        })?;
        serde_json::from_str::<AccountCredentials>(&text).map_err(|e| Error::Parse {
            path: path.display().to_string(),
            reason: format!("stored account credentials are unreadable: {e}"),
        })?
    } else {
        std::fs::create_dir_all(dir).map_err(|source| Error::Io {
            action: "create",
            path: dir.display().to_string(),
            source,
        })?;

        let new_account = NewAccount {
            // An empty contact list is allowed, but the CA uses it to reach an
            // operator about expiries and revocations.
            contact: if contact.is_empty() { &[] } else { &[contact] },
            terms_of_service_agreed: true,
            only_return_existing: false,
        };

        let (_account, credentials) = Account::builder()?
            .create(&new_account, directory_url.to_string(), None)
            .await?;
        write_private(dir, &credentials)?;
        credentials
    };

    let account = Account::builder()?.from_credentials(credentials).await?;
    Ok(account)
}

/// Persist account credentials with owner-only permissions.
///
/// The file is written to a temporary name and renamed, so a crash mid-write
/// cannot leave a truncated credentials file behind.
fn write_private(dir: &Path, credentials: &AccountCredentials) -> Result<()> {
    let path = dir.join(ACCOUNT_FILE);
    let tmp = dir.join(format!("{ACCOUNT_FILE}.tmp"));

    let text = serde_json::to_string(credentials).map_err(|e| Error::Parse {
        path: path.display().to_string(),
        reason: format!("cannot serialise credentials: {e}"),
    })?;

    std::fs::write(&tmp, text).map_err(|source| Error::Io {
        action: "write",
        path: tmp.display().to_string(),
        source,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| Error::Io {
                action: "chmod",
                path: tmp.display().to_string(),
                source,
            },
        )?;
    }

    std::fs::rename(&tmp, &path).map_err(|source| Error::Io {
        action: "rename",
        path: path.display().to_string(),
        source,
    })?;
    Ok(())
}
