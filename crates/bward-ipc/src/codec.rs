use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(u32),
    #[error("connection closed")]
    Closed,
}

/// Hard upper bound on a single frame; protects against runaway allocations.
pub const MAX_FRAME_BYTES: u32 = 16 * 1024 * 1024; // 16 MiB

pub async fn write_message<W, T>(w: &mut W, msg: &T) -> Result<(), CodecError>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let body = serde_json::to_vec(msg)?;
    let len = u32::try_from(body.len()).map_err(|_| CodecError::FrameTooLarge(u32::MAX))?;
    if len > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(len));
    }
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_message<R, T>(r: &mut R) -> Result<T, CodecError>
where
    R: AsyncReadExt + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(CodecError::Closed),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf);
    if len > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(len));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn write_then_read_roundtrip_string() {
        let (mut a, mut b) = duplex(1024);
        let value = "hello".to_string();
        write_message(&mut a, &value).await.unwrap();
        let got: String = read_message(&mut b).await.unwrap();
        assert_eq!(got, value);
    }

    #[tokio::test]
    async fn closed_connection_returns_closed_error() {
        let (a, mut b) = duplex(1024);
        drop(a);
        let err = read_message::<_, String>(&mut b).await.unwrap_err();
        assert!(matches!(err, CodecError::Closed));
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_on_read() {
        let (mut a, mut b) = duplex(64);
        // Write a length larger than MAX_FRAME_BYTES.
        let len = (MAX_FRAME_BYTES + 1).to_le_bytes();
        a.write_all(&len).await.unwrap();
        a.flush().await.unwrap();
        let err = read_message::<_, String>(&mut b).await.unwrap_err();
        assert!(matches!(err, CodecError::FrameTooLarge(_)));
    }
}
