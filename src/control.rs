use std::io::{Read, Write};
use std::net::TcpStream;

use anyhow::{anyhow, bail};

use crate::client::ReplayConfig;
use crate::proto::{self, Authentication, BackendMessage, Frame};

pub fn run_sql(config: &ReplayConfig, sql: &str) -> anyhow::Result<()> {
    let mut s = TcpStream::connect(config.server)?;
    s.set_nodelay(true)?;
    s.write_all(&proto::encode_startup(&[
        ("application_name", "pgr-control".to_string()),
        ("user", config.user.clone()),
        ("database", config.dbname.clone()),
    ]))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut queried = false;
    loop {
        while let Some((tag, len)) = proto::try_read_frame(&buf) {
            let msg = proto::parse_message(tag, &buf[5..len])
                .map_err(|_| anyhow!("malformed server message"))?;
            buf.drain(..len);
            match msg {
                BackendMessage::Authentication(Authentication::Ok) => {}
                BackendMessage::Authentication(Authentication::Cleartext) => {
                    let p = config
                        .password
                        .as_ref()
                        .ok_or_else(|| anyhow!("server requires a password"))?;
                    s.write_all(&proto::encode_password(p))?;
                }
                BackendMessage::Authentication(Authentication::Md5 { salt }) => {
                    let p = config
                        .password
                        .as_ref()
                        .ok_or_else(|| anyhow!("server requires a password"))?;
                    let h = proto::hash_md5_password(&config.user, p, &salt);
                    s.write_all(&proto::encode_password(&h))?;
                }
                BackendMessage::Authentication(Authentication::Unsupported(c)) => {
                    bail!("unsupported auth: {c}")
                }
                BackendMessage::ErrorResponse(e) => bail!("server error: {e}"),
                BackendMessage::ReadyForQuery => {
                    if queried {
                        s.write_all(&proto::TERMINATE_MSG)?;
                        return Ok(());
                    }
                    queried = true;
                    let mut f = Frame::new(proto::F_QUERY);
                    f.cstr(sql);
                    s.write_all(&f.finish())?;
                }
                BackendMessage::Other => {}
            }
        }
        let n = s.read(&mut chunk)?;
        if n == 0 {
            bail!("connection closed");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}
