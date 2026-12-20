use thiserror::Error;

#[derive(Debug, Error)]
pub enum YoujuError {
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    TomlDe(#[from] toml::de::Error),
    #[error(transparent)]
    TomlSer(#[from] toml::ser::Error),
}

pub type Result<T> = std::result::Result<T, YoujuError>;

impl YoujuError {
    pub fn msg(text: impl Into<String>) -> Self {
        Self::Message(text.into())
    }
}
