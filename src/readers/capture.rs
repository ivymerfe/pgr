use std::{
    fs::File,
    io::{self, Read},
};

use crate::readers::zstd::{ZReader, open_zstd};

pub type ClientId = u32;

pub const MSG_LSN: u8 = 1;
pub const MSG_CONNECT: u8 = 2;
pub const MSG_DISCONNECT: u8 = 3;
pub const MSG_SIMPLE_QUERY: u8 = 4;
pub const MSG_PARSE: u8 = 5;
pub const MSG_BIND: u8 = 6;
pub const MSG_EXECUTE: u8 = 7;
pub const MSG_CLOSE: u8 = 8;
pub const MSG_SYNC: u8 = 9;

pub struct BindParam {
    pub type_oid: u32,
    pub value: Option<Vec<u8>>,
}

pub enum ClientEvent {
    Lsn {
        lsn: u64,
        session_dir: String,
        spoof_file: String,
    },
    Connect {
        session_file: String,
    },
    Disconnect,
    SimpleQuery {
        text: String,
    },
    Parse {
        name: String,
        query: String,
        param_types: Vec<u32>,
    },
    Bind {
        portal: String,
        statement: String,
        result_formats: Vec<u16>,
        params: Vec<BindParam>,
    },
    Execute {
        portal: String,
        max_rows: i64,
    },
    Close {
        kind: u8,
        name: String,
    },
    Sync,
}

pub struct CaptureMessage {
    pub id: ClientId,
    pub ts: u64,
    pub duration_us: u32,
    pub think_us: u64,
    pub event_type: u8,
    pub event: ClientEvent,
}

pub struct CaptureReader {
    buf: ZReader,
    pub lsn: u64,
    pub start_ts: u64,
    pub session_dir: String,
    pub spoof_file: String,
}

impl CaptureReader {
    pub fn new(file: File) -> io::Result<Self> {
        let mut r = Self {
            buf: open_zstd(file)?,
            lsn: 0,
            start_ts: 0,
            session_dir: String::new(),
            spoof_file: String::new()
        };
        match r.read_event()? {
            Some(CaptureMessage {
                ts,
                event: ClientEvent::Lsn { lsn, session_dir, spoof_file },
                ..
            }) => {
                r.lsn = lsn;
                r.start_ts = ts;
                r.session_dir = session_dir;
                r.spoof_file = spoof_file;
                Ok(r)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capture must start with lsn",
            )),
        }
    }

    fn raw(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        self.buf.read_exact(&mut v)?;
        Ok(v)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.raw(1)?[0])
    }

    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.raw(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.raw(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.raw(8)?.try_into().unwrap()))
    }

    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let n = self.u32()? as usize;
        self.raw(n)
    }

    fn string(&mut self) -> io::Result<String> {
        Ok(String::from_utf8_lossy(&self.bytes()?).into_owned())
    }

    pub fn read_event(&mut self) -> io::Result<Option<CaptureMessage>> {
        let mut t = [0u8; 1];
        if self.buf.read(&mut t)? == 0 {
            return Ok(None);
        }
        match self.read_body(t[0]) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            r => r.map(Some),
        }
    }

    fn read_body(&mut self, t: u8) -> io::Result<CaptureMessage> {
        let id = self.u32()?;
        let ts = self.u64()?;
        let duration_us = self.u32()?;
        let event = match t {
            MSG_LSN => ClientEvent::Lsn {
                lsn: self.u64()?,
                session_dir: self.string()?,
                spoof_file: self.string()?,
            },
            MSG_CONNECT => ClientEvent::Connect {
                session_file: self.string()?,
            },
            MSG_DISCONNECT => ClientEvent::Disconnect,
            MSG_SIMPLE_QUERY => ClientEvent::SimpleQuery {
                text: self.string()?,
            },
            MSG_PARSE => {
                let name = self.string()?;
                let query = self.string()?;
                let n = self.u16()?;
                let mut param_types = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    param_types.push(self.u32()?);
                }
                ClientEvent::Parse {
                    name,
                    query,
                    param_types,
                }
            }
            MSG_BIND => {
                let portal = self.string()?;
                let statement = self.string()?;
                let nrf = self.u16()?;
                let mut result_formats = Vec::with_capacity(nrf as usize);
                for _ in 0..nrf {
                    result_formats.push(self.u16()?);
                }
                let np = self.u16()?;
                let mut params = Vec::with_capacity(np as usize);
                for _ in 0..np {
                    let type_oid = self.u32()?;
                    let len = self.u32()?;
                    let value = if len == u32::MAX {
                        None
                    } else {
                        Some(self.raw(len as usize)?)
                    };
                    params.push(BindParam { type_oid, value });
                }
                ClientEvent::Bind {
                    portal,
                    statement,
                    result_formats,
                    params,
                }
            }
            MSG_EXECUTE => ClientEvent::Execute {
                portal: self.string()?,
                max_rows: self.u64()? as i64,
            },
            MSG_CLOSE => ClientEvent::Close {
                kind: self.u8()?,
                name: self.string()?,
            },
            MSG_SYNC => ClientEvent::Sync,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown message type",
                ));
            }
        };
        Ok(CaptureMessage {
            id,
            ts,
            duration_us,
            think_us: 0,
            event_type: t,
            event,
        })
    }
}
