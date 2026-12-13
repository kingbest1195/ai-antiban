//! Low-level RFC 6455 loopback WebSocket framing helpers for `cdp_tz`.

use std::time::Instant;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

pub(super) const MAX_WS_LEN: usize = 8 * 1024 * 1024;
pub(super) const CANCEL: &str = "__cdp_cancelled__";
pub(super) const FRAME_TIMEOUT: &str = "__cdp_frame_timeout__";

pub(super) fn ensure(ok: bool, msg: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| msg.to_string())
}

#[derive(Default)]
pub(super) struct WsFrameState {
    pub(super) buf: Vec<u8>,
    pub(super) frag_op: Option<u8>,
    pub(super) frag_buf: Vec<u8>,
}

pub(super) async fn read_sock(
    s: &mut TcpStream,
    rx: &mut watch::Receiver<bool>,
    buf: &mut Vec<u8>,
    deadline: Option<Instant>,
) -> Result<(), String> {
    ensure(!*rx.borrow(), CANCEL)?;
    let mut tmp = [0u8; 4096];
    let sleep = async {
        match deadline {
            Some(dl) => tokio::time::sleep_until(dl.into()).await,
            None => std::future::pending::<()>().await,
        }
    };
    let got = tokio::select! {
        _ = rx.changed() => return Err(CANCEL.into()),
        _ = sleep => return Err(FRAME_TIMEOUT.into()),
        r = s.read(&mut tmp) => r.map_err(|e| e.to_string())?,
    };
    ensure(got > 0, "WS EOF")?;
    buf.extend_from_slice(&tmp[..got]);
    Ok(())
}

pub(super) async fn handshake(
    s: &mut TcpStream,
    rx: &mut watch::Receiver<bool>,
    buf: &mut Vec<u8>,
    port: u16,
    path: &str,
) -> Result<(), String> {
    let key = STANDARD.encode(uuid::Uuid::new_v4().as_bytes());
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
    let expected = STANDARD.encode(ctx.finish().as_ref());
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    s.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        ensure(buf.len() < 16 * 1024, "WS headers too large")?;
        read_sock(s, rx, buf, None).await?;
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| "WS non-UTF8")?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let (mut acc, mut upg, mut conn) = (false, false, false);
    for (k, v) in lines.filter_map(|l| l.split_once(':')) {
        let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim());
        acc |= kl == "sec-websocket-accept" && vt == expected;
        upg |= kl == "upgrade" && vt.eq_ignore_ascii_case("websocket");
        conn |= kl == "connection" && vt.to_ascii_lowercase().contains("upgrade");
    }
    let ok_status = status.contains(" 101 ") || status.ends_with(" 101");
    ensure(ok_status && acc && upg && conn, "WS handshake rejected")?;
    *buf = buf.split_off(end + 4);
    Ok(())
}

pub(super) async fn write_frame(s: &mut TcpStream, op: u8, payload: &[u8]) -> Result<(), String> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.push(0x80 | (op & 0x0f));
    let n = payload.len();
    if n < 126 {
        f.push(0x80 | n as u8);
    } else if n <= 65535 {
        f.extend_from_slice(&[0xfe, (n >> 8) as u8, n as u8]);
    } else {
        f.push(0xff);
        f.extend_from_slice(&(n as u64).to_be_bytes());
    }
    let mask = *uuid::Uuid::new_v4().as_bytes();
    f.extend_from_slice(&mask[..4]);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
    s.write_all(&f).await.map_err(|e| e.to_string())
}

fn try_pop_frame(buf: &mut Vec<u8>) -> Result<Option<(bool, u8, Vec<u8>)>, String> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let (fin, op, b) = ((buf[0] & 0x80) != 0, buf[0] & 0x0f, buf[1] & 0x7f);
    let mut hdr = 2usize;
    let len: usize = if b < 126 {
        b as usize
    } else {
        let ext = if b == 126 { 2 } else { 8 };
        if buf.len() < hdr + ext {
            return Ok(None);
        }
        let raw = &buf[hdr..hdr + ext];
        hdr += ext;
        usize::try_from(raw.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
            .map_err(|_| "WS size")?
    };
    ensure(len <= MAX_WS_LEN, "WS frame too large")?;
    let mask_len = if (buf[1] & 0x80) != 0 { 4 } else { 0 };
    if buf.len() < hdr + mask_len + len {
        return Ok(None);
    }
    let mut payload = buf[hdr + mask_len..hdr + mask_len + len].to_vec();
    if mask_len == 4 {
        let mask = &buf[hdr..hdr + 4];
        payload
            .iter_mut()
            .enumerate()
            .for_each(|(i, x)| *x ^= mask[i & 3]);
    }
    buf.drain(..hdr + mask_len + len);
    Ok(Some((fin, op, payload)))
}

pub(super) async fn read_text_until(
    s: &mut TcpStream,
    rx: &mut watch::Receiver<bool>,
    ws: &mut WsFrameState,
    dl: Option<Instant>,
) -> Result<Option<String>, String> {
    loop {
        while let Some((fin, op, payload)) = try_pop_frame(&mut ws.buf)? {
            match op {
                0x8 => {
                    let _ = write_frame(s, 0x8, &payload[..payload.len().min(2)]).await;
                    return Ok(None);
                }
                0x9 => {
                    write_frame(s, 0xA, &payload).await?;
                    continue;
                }
                0xA => continue,
                0..=2 => {
                    if op != 0 {
                        ws.frag_op = Some(op);
                        ws.frag_buf.clear();
                    } else {
                        ensure(ws.frag_op.is_some(), "WS continuation")?;
                    }
                    ensure(
                        ws.frag_buf.len() + payload.len() <= MAX_WS_LEN,
                        "WS overflow",
                    )?;
                    ws.frag_buf.extend_from_slice(&payload);
                    if fin && ws.frag_op.take() == Some(0x1) {
                        let bytes = std::mem::take(&mut ws.frag_buf);
                        return String::from_utf8(bytes)
                            .map(Some)
                            .map_err(|_| "WS UTF-8".into());
                    }
                }
                _ => return Err("WS unsupported opcode".into()),
            }
        }
        read_sock(s, rx, &mut ws.buf, dl).await?;
    }
}
