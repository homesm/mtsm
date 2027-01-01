//! Logging: to stderr, and the last lines in memory for the UI and the API.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

/// Lines kept in memory at most.
pub const RING_LINES: usize = 1000;
/// Bytes kept in memory at most.
pub const RING_BYTES: usize = 256 * 1024;
/// Characters of one line kept at most.
pub const LINE_MAX: usize = 2000;
/// Lines buffered for followers.
pub const FOLLOW_QUEUE: usize = 256;

#[derive(Clone, Debug, serde::Serialize)]
pub struct Line {
    pub seq: u64,
    pub at_ms: u64,
    pub level: &'static str,
    pub target: String,
    pub message: String,
}

struct Ring {
    lines: VecDeque<Line>,
    bytes: usize,
    seq: u64,
}

pub struct Logs {
    ring: Mutex<Ring>,
    follow: broadcast::Sender<Line>,
}

static LOGS: OnceLock<Arc<Logs>> = OnceLock::new();

pub fn logs() -> Option<&'static Arc<Logs>> {
    LOGS.get()
}

impl Logs {
    pub fn recent(&self, after: u64, limit: usize) -> Vec<Line> {
        let r = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let skip = r.lines.len().saturating_sub(limit);
        r.lines
            .iter()
            .skip(skip)
            .filter(|l| l.seq > after)
            .cloned()
            .collect()
    }

    pub fn follow(&self) -> broadcast::Receiver<Line> {
        self.follow.subscribe()
    }

    fn push(&self, mut line: Line) {
        let mut r = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        r.seq += 1;
        line.seq = r.seq;
        r.bytes += line.message.len() + line.target.len();
        r.lines.push_back(line.clone());
        while r.lines.len() > RING_LINES || r.bytes > RING_BYTES {
            match r.lines.pop_front() {
                Some(old) => r.bytes = r.bytes.saturating_sub(old.message.len() + old.target.len()),
                None => break,
            }
        }
        drop(r);
        let _ = self.follow.send(line);
    }
}

struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let name = field.name();
        // Never keep secrets in memory.
        if name.contains("password") || name.contains("secret") || name.contains("key") {
            let _ = write!(self.0, " {name}=…");
            return;
        }
        if name == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {name}={value:?}");
        }
    }
}

struct RingLayer(Arc<Logs>);

impl<S: Subscriber> Layer<S> for RingLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut m = Message(String::new());
        event.record(&mut m);
        let mut message = m.0;
        if message.len() > LINE_MAX {
            let mut cut = LINE_MAX;
            while !message.is_char_boundary(cut) {
                cut -= 1;
            }
            message.truncate(cut);
        }
        let meta = event.metadata();
        let level = match *meta.level() {
            Level::ERROR => "error",
            Level::WARN => "warn",
            Level::INFO => "info",
            Level::DEBUG => "debug",
            Level::TRACE => "trace",
        };
        let at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.0.push(Line {
            seq: 0,
            at_ms,
            level,
            target: meta.target().to_owned(),
            message,
        });
    }
}

/// Starts logging with `level` (`RUST_LOG` wins when it is set).
pub fn init(level: &str, ansi: bool) {
    let filter = std::env::var("RUST_LOG").ok().unwrap_or_else(|| {
        if level.contains('=') {
            level.to_owned()
        } else {
            format!("mtsm={level},mtsm_stack={level},mtsm_discovery={level},warn")
        }
    });
    let (follow, _) = broadcast::channel(FOLLOW_QUEUE);
    let logs = Arc::new(Logs {
        ring: Mutex::new(Ring {
            lines: VecDeque::new(),
            bytes: 0,
            seq: 0,
        }),
        follow,
    });
    let _ = LOGS.set(logs.clone());
    let env = EnvFilter::try_new(&filter).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(env)
        .with(fmt::layer().with_ansi(ansi).with_writer(std::io::stderr))
        .with(RingLayer(logs))
        .try_init();
}
