use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::addr::{mailbox_key, normalize_address};
use crate::auth::{hash_password, verify_password};
use crate::config::Config;
use crate::error::{Result, YoujuError};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserRecord {
    address: String,
    password_hash: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UserDb {
    #[serde(default)]
    users: Vec<UserRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: u64,
    pub uid: String,
    pub size: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct MailboxIndex {
    next_id: u64,
    #[serde(default)]
    messages: Vec<StoredMessage>,
}

#[derive(Clone)]
pub struct Store {
    inner: Arc<StoreInner>,
}

struct StoreInner {
    data_dir: PathBuf,
    users_path: PathBuf,
    mailboxes_dir: PathBuf,
    users_lock: Mutex<()>,
    mailbox_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl Store {
    pub fn open(config: &Config) -> Result<Self> {
        fs::create_dir_all(&config.data_dir)?;
        fs::create_dir_all(config.mailboxes_dir())?;
        let users_path = config.users_path();
        if !users_path.exists() {
            write_users(&users_path, &UserDb::default())?;
        }
        Ok(Self {
            inner: Arc::new(StoreInner {
                data_dir: config.data_dir.clone(),
                users_path,
                mailboxes_dir: config.mailboxes_dir(),
                users_lock: Mutex::new(()),
                mailbox_locks: Mutex::new(HashMap::new()),
            }),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.inner.data_dir
    }

    pub fn list_users(&self) -> Result<Vec<String>> {
        let _guard = self.inner.users_lock.lock().unwrap();
        let db = read_users(&self.inner.users_path)?;
        let mut names: Vec<String> = db.users.into_iter().map(|u| u.address).collect();
        names.sort();
        Ok(names)
    }

    pub fn user_exists(&self, address: &str) -> Result<bool> {
        let address = normalize_address(address)?;
        let _guard = self.inner.users_lock.lock().unwrap();
        let db = read_users(&self.inner.users_path)?;
        Ok(db.users.iter().any(|u| u.address == address))
    }

    pub fn add_user(&self, address: &str, password: &str) -> Result<String> {
        let address = normalize_address(address)?;
        let hash = hash_password(password)?;
        {
            let _guard = self.inner.users_lock.lock().unwrap();
            let mut db = read_users(&self.inner.users_path)?;
            if db.users.iter().any(|u| u.address == address) {
                return Err(YoujuError::msg(format!("user {address} already exists")));
            }
            db.users.push(UserRecord {
                address: address.clone(),
                password_hash: hash,
            });
            write_users(&self.inner.users_path, &db)?;
        }
        self.ensure_mailbox(&address)?;
        Ok(address)
    }

    pub fn set_password(&self, address: &str, password: &str) -> Result<String> {
        let address = normalize_address(address)?;
        let hash = hash_password(password)?;
        let _guard = self.inner.users_lock.lock().unwrap();
        let mut db = read_users(&self.inner.users_path)?;
        let Some(user) = db.users.iter_mut().find(|u| u.address == address) else {
            return Err(YoujuError::msg(format!("user {address} does not exist")));
        };
        user.password_hash = hash;
        write_users(&self.inner.users_path, &db)?;
        Ok(address)
    }

    pub fn delete_user(&self, address: &str) -> Result<String> {
        let address = normalize_address(address)?;
        let _guard = self.inner.users_lock.lock().unwrap();
        let mut db = read_users(&self.inner.users_path)?;
        let before = db.users.len();
        db.users.retain(|u| u.address != address);
        if db.users.len() == before {
            return Err(YoujuError::msg(format!("user {address} does not exist")));
        }
        write_users(&self.inner.users_path, &db)?;
        Ok(address)
    }

    pub fn authenticate(&self, address: &str, password: &str) -> Result<bool> {
        let address = match normalize_address(address) {
            Ok(a) => a,
            Err(_) => return Ok(false),
        };
        let _guard = self.inner.users_lock.lock().unwrap();
        let db = read_users(&self.inner.users_path)?;
        let Some(user) = db.users.iter().find(|u| u.address == address) else {
            return Ok(false);
        };
        Ok(verify_password(password, &user.password_hash))
    }

    pub fn deliver(&self, address: &str, raw: &[u8]) -> Result<StoredMessage> {
        let address = normalize_address(address)?;
        if !self.user_exists(&address)? {
            return Err(YoujuError::msg(format!("unknown local user {address}")));
        }
        let lock = self.mailbox_mutex(&address);
        let _guard = lock.lock().unwrap();
        self.ensure_mailbox_unlocked(&address)?;
        let dir = self.mailbox_dir(&address);
        let mut index = read_index(&dir)?;
        if index.next_id == 0 {
            index.next_id = 1;
        }
        let id = index.next_id;
        index.next_id += 1;
        let uid = format!("{id}.{}", unique_suffix());
        let filename = message_filename(id);
        let path = dir.join(&filename);
        atomic_write(&path, raw)?;
        let stored = StoredMessage {
            id,
            uid,
            size: raw.len(),
        };
        index.messages.push(stored.clone());
        write_index(&dir, &index)?;
        Ok(stored)
    }

    pub fn list_messages(&self, address: &str) -> Result<Vec<StoredMessage>> {
        let address = normalize_address(address)?;
        let lock = self.mailbox_mutex(&address);
        let _guard = lock.lock().unwrap();
        self.ensure_mailbox_unlocked(&address)?;
        let index = read_index(&self.mailbox_dir(&address))?;
        Ok(index.messages)
    }

    pub fn read_message(&self, address: &str, id: u64) -> Result<Vec<u8>> {
        let address = normalize_address(address)?;
        let lock = self.mailbox_mutex(&address);
        let _guard = lock.lock().unwrap();
        let dir = self.mailbox_dir(&address);
        let index = read_index(&dir)?;
        if !index.messages.iter().any(|m| m.id == id) {
            return Err(YoujuError::msg("message not found"));
        }
        let path = dir.join(message_filename(id));
        fs::read(&path).map_err(|e| YoujuError::msg(format!("failed to read message: {e}")))
    }

    pub fn delete_messages(&self, address: &str, ids: &[u64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let address = normalize_address(address)?;
        let lock = self.mailbox_mutex(&address);
        let _guard = lock.lock().unwrap();
        let dir = self.mailbox_dir(&address);
        let mut index = read_index(&dir)?;
        for id in ids {
            index.messages.retain(|m| m.id != *id);
            let path = dir.join(message_filename(*id));
            if path.exists() {
                fs::remove_file(&path)?;
            }
        }
        write_index(&dir, &index)?;
        Ok(())
    }

    fn ensure_mailbox(&self, address: &str) -> Result<()> {
        let lock = self.mailbox_mutex(address);
        let _guard = lock.lock().unwrap();
        self.ensure_mailbox_unlocked(address)
    }

    fn ensure_mailbox_unlocked(&self, address: &str) -> Result<()> {
        let dir = self.mailbox_dir(address);
        fs::create_dir_all(&dir)?;
        let index_path = dir.join("index.toml");
        if !index_path.exists() {
            write_index(
                &dir,
                &MailboxIndex {
                    next_id: 1,
                    messages: Vec::new(),
                },
            )?;
        }
        Ok(())
    }

    fn mailbox_dir(&self, address: &str) -> PathBuf {
        self.inner.mailboxes_dir.join(mailbox_key(address))
    }

    fn mailbox_mutex(&self, address: &str) -> Arc<Mutex<()>> {
        let mut map = self.inner.mailbox_locks.lock().unwrap();
        map.entry(address.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

fn message_filename(id: u64) -> String {
    format!("{id:010}.eml")
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}")
}

fn read_users(path: &Path) -> Result<UserDb> {
    if !path.exists() {
        return Ok(UserDb::default());
    }
    let text = fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(UserDb::default());
    }
    Ok(toml::from_str(&text)?)
}

fn write_users(path: &Path, db: &UserDb) -> Result<()> {
    let text = toml::to_string_pretty(db)?;
    atomic_write(path, text.as_bytes())?;
    restrict_permissions(path);
    Ok(())
}

fn read_index(dir: &Path) -> Result<MailboxIndex> {
    let path = dir.join("index.toml");
    if !path.exists() {
        return Ok(MailboxIndex {
            next_id: 1,
            messages: Vec::new(),
        });
    }
    let text = fs::read_to_string(&path)?;
    Ok(toml::from_str(&text)?)
}

fn write_index(dir: &Path, index: &MailboxIndex) -> Result<()> {
    let text = toml::to_string_pretty(index)?;
    atomic_write(&dir.join("index.toml"), text.as_bytes())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn temp_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: dir.path().to_path_buf(),
            ..Config::default()
        };
        let store = Store::open(&cfg).unwrap();
        (dir, store)
    }

    #[test]
    fn user_lifecycle_and_auth() {
        let (_dir, store) = temp_store();
        store.add_user("Alice@Example.Local", "secret").unwrap();
        assert!(store.user_exists("alice@example.local").unwrap());
        assert!(store.authenticate("alice@example.local", "secret").unwrap());
        assert!(!store.authenticate("alice@example.local", "nope").unwrap());
        store
            .set_password("alice@example.local", "new-secret")
            .unwrap();
        assert!(store
            .authenticate("alice@example.local", "new-secret")
            .unwrap());
        store.delete_user("alice@example.local").unwrap();
        assert!(!store.user_exists("alice@example.local").unwrap());
    }

    #[test]
    fn deliver_list_read_delete() {
        let (_dir, store) = temp_store();
        store.add_user("bob@localhost", "pw").unwrap();
        let stored = store
            .deliver("bob@localhost", b"Subject: hi\r\n\r\nhello\r\n")
            .unwrap();
        let list = store.list_messages("bob@localhost").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, stored.id);
        let raw = store.read_message("bob@localhost", stored.id).unwrap();
        assert!(raw.windows(5).any(|w| w == b"hello"));
        store
            .delete_messages("bob@localhost", &[stored.id])
            .unwrap();
        assert!(store.list_messages("bob@localhost").unwrap().is_empty());
    }
}
