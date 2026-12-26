use crate::error::CoreResult;
use crate::model::ChecksumAlg;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt};

pub async fn compute_stream_checksum<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    alg: ChecksumAlg,
) -> CoreResult<String> {
    let mut buf = vec![0u8; 64 * 1024];
    match alg {
        ChecksumAlg::Md5 => {
            let mut h = Md5::new();
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
        ChecksumAlg::Sha1 => {
            let mut h = Sha1::new();
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
        ChecksumAlg::Sha256 => {
            let mut h = Sha256::new();
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
        ChecksumAlg::Sha512 => {
            let mut h = Sha512::new();
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
    }
}

pub async fn compute_file_checksum(path: &Path, alg: ChecksumAlg) -> CoreResult<String> {
    let mut f = tokio::fs::File::open(path).await?;
    compute_stream_checksum(&mut f, alg).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checksum_vectors() {
        let data = b"hello rustscp";
        let md5 = compute_stream_checksum(&mut &data[..], ChecksumAlg::Md5)
            .await
            .unwrap();
        let sha256 = compute_stream_checksum(&mut &data[..], ChecksumAlg::Sha256)
            .await
            .unwrap();
        assert_eq!(md5.len(), 32);
        assert_eq!(sha256.len(), 64);

        let empty_sha256 = compute_stream_checksum(&mut &b""[..], ChecksumAlg::Sha256)
            .await
            .unwrap();
        assert_eq!(
            empty_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
