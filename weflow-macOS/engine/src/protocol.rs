use std::io::{self, Read, Write};

use prost::Message;

pub mod alpha {
    pub mod common {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/alpha.common.v1.rs"));
        }
    }
    pub mod key {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/alpha.key.v1.rs"));
        }
    }
    pub mod native {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/alpha.native.v1.rs"));
        }
    }
    pub mod security {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/alpha.security.v1.rs"));
        }
    }
    pub mod engine {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/alpha.engine.v1.rs"));
        }
    }
    pub mod transport {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/alpha.transport.v1.rs"));
        }
    }
}

use alpha::common::v1::AlphaError;
use alpha::transport::v1::{engine_server_frame, EngineServerFrame};

pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub const SUPPORTED_METHOD_IDS: &[u32] = &[
    10, 11, 12, 13, 14, 15, 16, 17, 29, 30, 42, 48, 50, 52, 53, 54, 69, 70, 89, 90, 91, 92, 93, 94,
    95, 96, 97, 98, 108, 110, 111, 112, 120, 121, 122, 123, 124, 125, 129, 132, 150, 151, 152, 153,
    154,
];

/// Emits the exact startup readiness marker expected by `apps/desktop/src/main/lite-runtime-service.ts`.
pub fn emit_watch_ready() {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        r#"{{"schema":"alpha.diagnostic.v1","module":"runtime","operation":"watch","outcome":"ready","stage":"startup","code":"LITE_RUNTIME_WATCH_READY"}}"#
    );
    let _ = stderr.flush();
}

/// Reads a single 4-byte big-endian u32 length-delimited frame from `reader`.
/// Returns `Ok(None)` only on clean EOF at a frame boundary.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame header",
                ));
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > DEFAULT_MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FRAME_TOO_LARGE",
        ));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Writes a 4-byte big-endian u32 length-delimited `EngineServerFrame` to `writer`.
pub fn write_frame(writer: &mut impl Write, frame: &EngineServerFrame) -> io::Result<()> {
    let payload = frame.encode_to_vec();
    if payload.len() > DEFAULT_MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FRAME_TOO_LARGE",
        ));
    }
    let header = (payload.len() as u32).to_be_bytes();
    writer.write_all(&header)?;
    writer.write_all(&payload)?;
    writer.flush()
}

pub fn make_alpha_error(code: &str, category: &str, retryable: bool) -> AlphaError {
    AlphaError {
        code: code.to_string(),
        category: category.to_string(),
        retryable,
        user_message_key: code.to_string(),
        diagnostic_id: uuid::Uuid::new_v4().to_string(),
        details: Vec::new(),
    }
}

pub fn ok_frame(request_id: u64, response: engine_server_frame::Response) -> EngineServerFrame {
    EngineServerFrame {
        request_id,
        error: None,
        response: Some(response),
    }
}

pub fn err_frame(request_id: u64, code: &str, category: &str, retryable: bool) -> EngineServerFrame {
    EngineServerFrame {
        request_id,
        error: Some(make_alpha_error(code, category, retryable)),
        response: None,
    }
}

#[derive(Debug, Clone)]
pub struct EngineError {
    pub code: String,
    pub category: &'static str,
    pub retryable: bool,
}

impl EngineError {
    pub fn new(code: impl Into<String>, category: &'static str) -> Self {
        Self {
            code: code.into(),
            category,
            retryable: false,
        }
    }

    pub fn validation(code: impl Into<String>) -> Self {
        Self::new(code, "validation")
    }

    pub fn not_found(code: impl Into<String>) -> Self {
        Self::new(code, "state")
    }

    pub fn internal(code: impl Into<String>) -> Self {
        Self::new(code, "internal")
    }

    pub fn into_frame(self, request_id: u64) -> EngineServerFrame {
        err_frame(request_id, &self.code, self.category, self.retryable)
    }
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code)
    }
}

impl std::error::Error for EngineError {}
