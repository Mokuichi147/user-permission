//! `user-permission-core` – async user / group management with SQLite or
//! HTTP relay backend. axum-based HTTP server and CLI live in the
//! companion [`user_permission`](https://docs.rs/user-permission) crate.
//!
//! ```no_run
//! use std::time::Duration;
//! use user_permission_core::Database;
//!
//! # async fn run() -> user_permission_core::Result<()> {
//! let db = Database::open_local("app.db", Some("secret.key")).await?;
//! let user = db.users().create("alice", "password123", "Alice", None).await?;
//! let token = db
//!     .login("alice", "password123", Duration::from_secs(3600))
//!     .await?;
//! assert!(token.is_some());
//! # let _ = user;
//! # Ok(())
//! # }
//! ```

mod app;
mod database;
mod error;
mod group;
mod password;
mod permission;
mod policy;
mod relay;
mod service_client;
mod token;
mod user;

pub use app::{App, AppManager, Permission};
pub use database::{Database, Principal};
pub use error::{Error, Result};
pub use group::{Group, GroupManager, GroupRole, GroupUpdate, Membership};
pub use password::{
    validate as validate_password, PasswordPolicy, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN,
};
pub use permission::{
    app_of, is_system_permission, PermissionSet, PERM_ADMIN, PERM_GROUPS_READ, PERM_GROUPS_WRITE,
    PERM_USERS_READ, PERM_USERS_WRITE, SYSTEM_PERMISSIONS,
};
pub use policy::{Access, Action};
pub use service_client::{
    validate_scopes, ServiceClient, ServiceClientManager, ALL_SCOPES, SCOPE_GROUPS_READ,
    SCOPE_USERS_READ,
};
pub use user::{User, UserManager, UserUpdate};
