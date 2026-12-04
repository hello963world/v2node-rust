use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("config error: {0}")]
    Config(String),

    #[error("panel API error: {0}")]
    Panel(String),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("proxy error: {0}")]
    Proxy(String),

    #[error("acme error: {0}")]
    Acme(String),

    #[error("{0}")]
    Other(#[from] anyhow::Error),
}
