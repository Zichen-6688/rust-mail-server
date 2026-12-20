use std::io;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

pub struct ProtoStream<S> {
    inner: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ProtoStream<S> {
    pub fn new(stream: S) -> Self {
        Self {
            inner: BufReader::new(stream),
        }
    }

    pub fn buffer_is_empty(&self) -> bool {
        self.inner.buffer().is_empty()
    }

    pub fn into_inner(self) -> S {
        self.inner.into_inner()
    }

    pub async fn read_line(&mut self, max: usize) -> io::Result<Option<String>> {
        let mut buf = Vec::new();
        loop {
            let available = self.inner.fill_buf().await?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                buf.extend_from_slice(&available[..=pos]);
                self.inner.consume(pos + 1);
                break;
            }
            let n = available.len();
            buf.extend_from_slice(available);
            self.inner.consume(n);
            if buf.len() > max {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "protocol line too long",
                ));
            }
        }
        if buf.len() > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "protocol line too long",
            ));
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        String::from_utf8(buf)
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "protocol line is not UTF-8"))
    }

    pub async fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        self.inner.get_mut().write_all(data).await
    }

    pub async fn write_line(&mut self, line: &str) -> io::Result<()> {
        self.write_bytes(line.as_bytes()).await?;
        self.write_bytes(b"\r\n").await?;
        self.inner.get_mut().flush().await
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        self.inner.get_mut().flush().await
    }
}
