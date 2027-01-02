//! The set-up conversations: adding a device by its setup code, adding a Matter network, a
//! network's name and label, the Wi-Fi and Thread credentials devices added over Bluetooth get,
//! removing an empty network, sharing a device with another app, and bringing back a device that
//! does not answer. Each runs as a task of its own; the module's loop hands it the core's answers.

use std::future::Future;
use std::time::Duration;

use homesm_modkit::{Notifier, Reply};
use homesm_protocol::{
    Choice, RpcError, SetupFlow, SetupStartParams, SetupStep, Step, code, connects, purpose,
};
use mtsm_stack::commission::Step as Progress;
use mtsm_stack::{CommissionOptions, Controller, ControllerEvent};
use serde_json::{Map, Value as Json, json};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;

use super::thread::{self as th, Source};
use super::translate::{self as tr, at, cl};
use super::{Internal, commands};

pub const ADD: &str = "add";
pub const NETWORK: &str = "network";
pub const NETWORK_SETTINGS: &str = "network_settings";
pub const WIFI: &str = "wifi";
pub const THREAD: &str = "thread";
pub const SHARE: &str = "share";
pub const REMOVE_NETWORK: &str = "remove_network";
pub const RECONNECT: &str = "reconnect";

/// Conversations open at once at most; a new one ends the oldest.
pub const MAX_OPEN: usize = 8;
/// Answers queued for one conversation at most.
const INPUTS: usize = 2;
/// A conversation nobody answered for this long ends.
pub const IDLE: Duration = Duration::from_secs(30 * 60);
/// After its last step a conversation answers with it for this long.
pub const LINGER: Duration = Duration::from_secs(60);
/// One wait for a device that does not answer (the protocol allows 4 minutes).
pub const RECONNECT_WAIT: Duration = Duration::from_secs(120);
/// How long a shared device's commissioning window stays open, in seconds.
pub const SHARE_WINDOW_S: u16 = 300;
/// How long commissioning looks for the device.
pub const DISCOVERY: Duration = Duration::from_secs(60);
/// The longest Wi-Fi name (bytes) and password (characters), and Thread dataset (bytes).
pub const SSID_MAX: usize = 32;
pub const PASSWORD_MAX: usize = 64;
pub const DATASET_MAX: usize = 254;

/// The conversations `hello` lists.
pub fn flows() -> Vec<SetupFlow> {
    vec![
        SetupFlow::new(ADD, "Add a Matter device")
            .purpose(purpose::ADD)
            .connects(connects::MATTER),
        SetupFlow::new(NETWORK, "Add a Matter network")
            .purpose(purpose::NETWORK)
            .connects(connects::MATTER),
        SetupFlow::new(NETWORK_SETTINGS, "Name and label of the network"),
        SetupFlow::new(WIFI, "Wi-Fi for new devices"),
        SetupFlow::new(THREAD, "Thread network for new devices"),
        SetupFlow::new(SHARE, "Share a device with another app"),
        SetupFlow::new(REMOVE_NETWORK, "Remove the network"),
        SetupFlow::new(RECONNECT, "Bring a device back")
            .purpose(purpose::RECONNECT)
            .connects(connects::MATTER),
    ]
}

/// What the conversations need of the module.
#[derive(Clone)]
pub struct Ctx {
    pub ctrl: Controller,
    pub notifier: Notifier,
    pub internal: mpsc::Sender<Internal>,
    /// The Thread module's networks.
    pub thread: Source,
}

pub type Input = (Map<String, Json>, Reply<SetupStep>);

/// An open conversation.
pub struct Handle {
    pub flow_id: String,
    inputs: mpsc::Sender<Input>,
    task: tokio::task::JoinHandle<()>,
}

impl Handle {
    pub fn finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Hands the conversation the core's answer to its step.
    pub fn step(&self, input: Map<String, Json>, reply: Reply<SetupStep>) {
        match self.inputs.try_send((input, reply)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full((_, reply))) => {
                let _ = reply.send(Err(RpcError::new(
                    code::BUSY,
                    "the conversation is still working on an answer",
                )));
            }
            Err(mpsc::error::TrySendError::Closed((_, reply))) => {
                let _ = reply.send(Err(RpcError::new(
                    code::INVALID_PARAMS,
                    "the set-up conversation has ended",
                )));
            }
        }
    }

    pub fn abort(&self) {
        self.task.abort();
    }
}

/// Starts the conversation `params.flow`; its first step answers `reply`.
pub fn start(ctx: Ctx, params: SetupStartParams, reply: Reply<SetupStep>) -> Option<Handle> {
    let known = [
        ADD,
        NETWORK,
        NETWORK_SETTINGS,
        WIFI,
        THREAD,
        SHARE,
        REMOVE_NETWORK,
        RECONNECT,
    ];
    let Some(flow) = known.into_iter().find(|f| *f == params.flow) else {
        let _ = reply.send(Err(RpcError::new(
            code::INVALID_PARAMS,
            format!("no set-up conversation {}", params.flow),
        )));
        return None;
    };
    let flow_id = format!("f_{}", homesm_base::ids::random(10));
    let (tx, rx) = mpsc::channel(INPUTS);
    let c = Conversation {
        ctx,
        flow_id: flow_id.clone(),
        inputs: rx,
        network: params.network,
        device: params.device,
    };
    let task = match flow {
        ADD => tokio::spawn(c.add(reply)),
        NETWORK => tokio::spawn(c.new_network(reply)),
        NETWORK_SETTINGS => tokio::spawn(c.network_settings(reply)),
        WIFI => tokio::spawn(c.wifi(reply)),
        THREAD => tokio::spawn(c.thread(reply)),
        SHARE => tokio::spawn(c.share(reply)),
        REMOVE_NETWORK => tokio::spawn(c.remove_network(reply)),
        _ => tokio::spawn(c.reconnect(reply)),
    };
    Some(Handle {
        flow_id,
        inputs: tx,
        task,
    })
}

/// The id a choice step was answered with.
fn chosen(input: &Map<String, Json>) -> Option<&str> {
    input.get("choice").and_then(Json::as_str)
}

fn stopping(input: &Map<String, Json>) -> bool {
    input.get("cancel").and_then(Json::as_bool) == Some(true) || chosen(input) == Some("stop")
}

fn field<'a>(input: &'a Map<String, Json>, name: &str) -> &'a str {
    input.get(name).and_then(Json::as_str).map_or("", str::trim)
}

/// A progress step whose work has no measure.
fn working(title: &str, text: &str) -> Step {
    let mut s = Step::progress(title, Some(text.to_owned()), 0.0);
    s.progress = None;
    s
}

/// Where a commissioning is, for people.
fn commissioning_step(step: Progress) -> Step {
    let (text, per_cent) = match step {
        Progress::Connecting => ("Looking for the device…", 5.0),
        Progress::ReadingDevice => ("Reading the device…", 15.0),
        Progress::ArmingFailSafe => ("Preparing the device…", 25.0),
        Progress::Regulatory => ("Setting the device's region…", 30.0),
        Progress::Attestation => ("Checking that the device is certified…", 40.0),
        Progress::Certificates => ("Giving the device its certificate…", 50.0),
        Progress::Network => ("Giving the device the home's network…", 60.0),
        Progress::FindingOnNetwork => ("Finding the device on the network…", 70.0),
        Progress::Operational => ("Connecting to the device securely…", 80.0),
        Progress::Completing => ("Finishing…", 90.0),
        Progress::Done => ("Reading what the device has…", 95.0),
    };
    Step::progress("Adding the device", Some(text.to_owned()), per_cent)
}

/// The end of a set-up a person stops; a device that had joined by then stays.
fn stopped_step(joined: bool) -> Step {
    let text = if joined {
        "The device had joined already, so it is added. Remove it if you do not want it."
    } else {
        "The device was not added."
    };
    Step::done("Stopped", Some(text.into()))
}

/// What a person reads about a device just added: that it answers, and what did not check out
/// about its certificates.
fn added_text(model: Option<&str>, notes: &[String]) -> String {
    let mut text = format!("{} is added and answers.", model.unwrap_or("The device"));
    if !notes.is_empty() {
        text.push_str(&format!(
            " It did not prove that it is a certified Matter device ({}). If you do not know where it comes from, \
             remove it.",
            notes.join("; ")
        ));
    }
    text
}

const CODE_HELP: &str = "The QR code's text (MT:…) or the 11- or 21-digit number on the device, \
its box or its manual. A device that is in Apple Home, Google Home, Alexa or SmartThings already: \
share it from that app (it turns on pairing mode and shows a new setup code), then enter that code here.";

fn add_form(note: Option<String>, bluetooth: bool) -> Step {
    let how = if bluetooth {
        "Bring the device close to this hub and put it in pairing mode (a new or reset device is in it when it is \
         powered): it is found on the network or over Bluetooth."
    } else {
        "This hub has no Bluetooth: only a device already on the network can be added (one shared from another \
         app, or one on Wi-Fi or Ethernet in pairing mode)."
    };
    let text = match note {
        Some(n) => format!("{n}\n\n{how}"),
        None => how.to_owned(),
    };
    Step::form(
        "Add a Matter device",
        Some(text),
        json!({
            "type": "object",
            "properties": {
                "code": {"type": "string", "title": "Setup code", "description": CODE_HELP, "minLength": 11, "maxLength": 64},
                "name": {"type": "string", "title": "Name", "maxLength": tr::LABEL_MAX,
                         "description": "What the device is called in the home; leave it empty for the name it brings."},
            },
            "required": ["code"],
            "order": ["code", "name"],
        }),
    )
}

/// A setup code as the controller reads it: a QR code's text as it is, a manual code's digits.
fn normalise_code(s: &str) -> String {
    let s = s.trim();
    if s.to_ascii_uppercase().starts_with("MT:") {
        s.to_owned()
    } else {
        s.chars().filter(char::is_ascii_digit).collect()
    }
}

/// A manual pairing code as people read it: 1234-567-8901.
fn spaced_code(code: &str) -> String {
    if code.len() == 11 && code.is_ascii() {
        format!("{}-{}-{}", &code[..4], &code[4..7], &code[7..])
    } else {
        code.to_owned()
    }
}

/// Whether a Thread operational dataset holds a channel, an extended PAN id and a network key.
pub fn valid_dataset(d: &[u8]) -> bool {
    let (mut i, mut seen) = (0usize, [false; 3]);
    while i + 2 <= d.len() {
        let (t, len) = (d[i], usize::from(d[i + 1]));
        if i + 2 + len > d.len() {
            return false;
        }
        match t {
            0 => seen[0] = true,
            2 => seen[1] = true,
            5 => seen[2] = len == 16,
            _ => {}
        }
        i += 2 + len;
    }
    i == d.len() && seen.iter().all(|s| *s)
}

async fn next_event(events: &mut Option<broadcast::Receiver<ControllerEvent>>) -> Option<ControllerEvent> {
    match events {
        Some(rx) => loop {
            match rx.recv().await {
                Ok(e) => return Some(e),
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => {
                    *events = None;
                    return None;
                }
            }
        },
        None => std::future::pending().await,
    }
}

/// What the add conversation does after a commissioning.
enum Next {
    /// Back to the form, answering this.
    Back(Reply<SetupStep>),
    End,
}

struct Conversation {
    ctx: Ctx,
    flow_id: String,
    inputs: mpsc::Receiver<Input>,
    network: Option<String>,
    device: Option<String>,
}

impl Conversation {
    fn step(&self, step: Step) -> SetupStep {
        SetupStep::new(self.flow_id.clone(), step)
    }

    fn answer(&self, reply: Reply<SetupStep>, step: Step) {
        let _ = reply.send(Ok(self.step(step)));
    }

    fn later(&self, step: Step) {
        self.ctx.notifier.setup_updated(self.step(step));
    }

    /// The next answer, or `None` when nobody answered for [`IDLE`], the module stops, or the
    /// person left (`{"cancel": true}`, answered with `done`).
    async fn next(&mut self) -> Option<Input> {
        let (input, reply) = tokio::time::timeout(IDLE, self.inputs.recv())
            .await
            .ok()
            .flatten()?;
        if stopping(&input) && chosen(&input) != Some("stop") {
            self.answer(reply, Step::done("Stopped", None));
            return None;
        }
        Some((input, reply))
    }

    async fn ask(&mut self, reply: Reply<SetupStep>, step: Step) -> Option<Input> {
        self.answer(reply, step);
        self.next().await
    }

    /// Ends with `step` (the answer to `reply`, or `setup.updated`) and answers with it while the
    /// core still asks.
    async fn end(&mut self, reply: Option<Reply<SetupStep>>, step: Step) {
        match reply {
            Some(r) => self.answer(r, step.clone()),
            None => self.later(step.clone()),
        }
        while let Ok(Some((_, r))) = tokio::time::timeout(LINGER, self.inputs.recv()).await {
            self.answer(r, step.clone());
        }
    }

    /// Runs `work` while `progress` shows, answering whatever comes meanwhile with it. `None`
    /// when the person stopped it or the module stops.
    async fn working<T>(
        &mut self,
        reply: Option<Reply<SetupStep>>,
        progress: Step,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        match reply {
            Some(r) => self.answer(r, progress.clone()),
            None => self.later(progress.clone()),
        }
        tokio::pin!(work);
        loop {
            tokio::select! {
                done = &mut work => return Some(done),
                input = self.inputs.recv() => {
                    let (input, r) = input?;
                    if stopping(&input) {
                        self.answer(r, Step::done("Stopped", None));
                        return None;
                    }
                    self.answer(r, progress.clone());
                }
            }
        }
    }

    /// The network the conversation is for: the one HomeSM named, the only one, or the one the
    /// person picks.
    async fn network_of(&mut self, reply: Reply<SetupStep>) -> Option<(u64, Reply<SetupStep>)> {
        let nets = self.ctx.ctrl.networks();
        if let Some(id) = self.network.clone() {
            return match tr::parse_network(&id).filter(|n| nets.iter().any(|x| x.id == *n)) {
                Some(n) => Some((n, reply)),
                None => {
                    let _ = reply.send(Err(RpcError::new(
                        code::INVALID_PARAMS,
                        format!("no Matter network {id}"),
                    )));
                    None
                }
            };
        }
        if let [only] = nets.as_slice() {
            return Some((only.id, reply));
        }
        let choices: Vec<Choice> = nets
            .iter()
            .map(|n| {
                Choice::new(tr::network_id(n.id), tr::clip(&n.name, tr::LABEL_MAX))
                    .text(format!("{} devices, {} answer", n.nodes, n.online))
            })
            .collect();
        let mut reply = reply;
        loop {
            let step = Step::choice(
                "Which Matter network?",
                Some("Each network is a home of its own.".into()),
                choices.clone(),
            );
            let (input, r) = self.ask(reply, step).await?;
            if let Some(n) = chosen(&input)
                .and_then(tr::parse_network)
                .filter(|n| nets.iter().any(|x| x.id == *n))
            {
                return Some((n, r));
            }
            reply = r;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Adding a device

    async fn add(mut self, reply: Reply<SetupStep>) {
        let Some((net, mut reply)) = self.network_of(reply).await else {
            return;
        };
        if self.ctx.ctrl.network_stopped(net) {
            self.end(Some(reply), stopped_network()).await;
            return;
        }
        let mut note = None;
        loop {
            let form = add_form(note.take(), self.ctx.ctrl.bluetooth_available());
            let Some((input, r)) = self.ask(reply, form).await else {
                return;
            };
            let code = normalise_code(field(&input, "code"));
            if let Err(e) = mtsm_discovery::setup_payload::parse(&code) {
                note = Some(format!(
                    "That is not a Matter setup code ({e}). Check the digits, or scan the QR code again."
                ));
                reply = r;
                continue;
            }
            let name = Some(field(&input, "name"))
                .filter(|n| !n.is_empty())
                .map(|n| tr::clip(n, tr::LABEL_MAX));
            match self.commission(net, code, name, r).await {
                Next::Back(r) => reply = r,
                Next::End => return,
            }
        }
    }

    async fn commission(
        &mut self,
        net: u64,
        code: String,
        name: Option<String>,
        reply: Reply<SetupStep>,
    ) -> Next {
        let ctrl = self.ctx.ctrl.clone();
        let thread = self.ctx.thread.clone();
        let op = crate::cr_op();
        let opts = CommissionOptions {
            discovery_timeout: Some(DISCOVERY),
            op,
            target: Some(net),
            ..CommissionOptions::default()
        };
        let mut events = Some(ctrl.events());
        let _ = self.ctx.internal.send(Internal::Adding(net, true)).await;
        let mut task = tokio::spawn(async move {
            // A Thread device added over Bluetooth gets the Thread module's network as it is now.
            thread.update(&ctrl).await;
            ctrl.commission_code(&code, opts).await
        });
        let mut current = commissioning_step(Progress::Connecting);
        // The device has joined: only what it has is still being read.
        let mut joined = false;
        self.answer(reply, current.clone());
        let result = loop {
            tokio::select! {
                r = &mut task => break r,
                ev = next_event(&mut events) => {
                    if let Some(ControllerEvent::Commissioning { op: o, step }) = ev
                        && o == op
                    {
                        joined = step == Progress::Done;
                        current = commissioning_step(step);
                        self.later(current.clone());
                    }
                }
                input = self.inputs.recv() => match input {
                    None => {
                        task.abort();
                        let _ = self.ctx.internal.send(Internal::Adding(net, false)).await;
                        return Next::End;
                    }
                    Some((i, r)) => {
                        if stopping(&i) {
                            task.abort();
                            let _ = self.ctx.internal.send(Internal::Adding(net, false)).await;
                            self.end(Some(r), stopped_step(joined)).await;
                            return Next::End;
                        }
                        self.answer(r, current.clone());
                    }
                },
            }
        };
        match result {
            Ok(Ok(node_id)) => {
                let (tx, rx) = oneshot::channel();
                let _ = self
                    .ctx
                    .internal
                    .send(Internal::Added {
                        node_id,
                        name,
                        reply: tx,
                    })
                    .await;
                let added = rx.await.ok().flatten();
                let _ = self.ctx.internal.send(Internal::Adding(net, false)).await;
                let (device, model) = match added {
                    Some((d, m)) => (Some(d), m),
                    None => (None, None),
                };
                let notes = self
                    .ctx
                    .ctrl
                    .with_node(node_id, |n, _| n.attestation_notes.clone())
                    .unwrap_or_default();
                let text = added_text(model.as_deref(), &notes);
                self.end(None, Step::done("Added", Some(text)).device(device))
                    .await;
                Next::End
            }
            Ok(Err(e)) => {
                let _ = self.ctx.internal.send(Internal::Adding(net, false)).await;
                let hint = "Check that the device is in pairing mode and close to this hub, and that the code is its own. \
                            A device added to another app before can be shared from there.";
                self.later(Step::error(
                    "The device was not added",
                    Some(format!("{}. {hint}", commands::describe(&e))),
                ));
                match self.next().await {
                    Some((_, r)) => Next::Back(r),
                    None => Next::End,
                }
            }
            Err(_) => {
                let _ = self.ctx.internal.send(Internal::Adding(net, false)).await;
                self.end(
                    None,
                    Step::error("The device was not added", Some("Adding it stopped.".into())),
                )
                .await;
                Next::End
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Networks

    async fn new_network(mut self, reply: Reply<SetupStep>) {
        let count = self.ctx.ctrl.networks().len();
        let default = format!("Matter network {}", count + 1);
        let form = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "title": "Name", "minLength": 1, "maxLength": tr::LABEL_MAX, "default": default},
                "label": {"type": "string", "title": "Name other apps show", "maxLength": 32, "default": "HomeSM",
                          "description": "The devices show it to other apps they are in (Apple Home, Google Home …)."},
            },
            "required": ["name"],
            "order": ["name", "label"],
        });
        let text = "A Matter network is a fabric of its own, with its own keys: a home of its own on this hub gets its \
                    own network, and the devices of one network are not seen on another.";
        let Some((input, reply)) = self
            .ask(reply, Step::form("Add a Matter network", Some(text.into()), form))
            .await
        else {
            return;
        };
        let name = Some(field(&input, "name"))
            .filter(|n| !n.is_empty())
            .map_or(default, |n| tr::clip(n, tr::LABEL_MAX));
        let label = tr::clip(field(&input, "label"), 32);
        let step = match self.ctx.ctrl.create_network(&name, &label).await {
            Ok(n) => Step::done(
                "Network added",
                Some(format!(
                    "“{}” is ready: add devices to it with Add a Matter device.",
                    n.name
                )),
            ),
            Err(e) => Step::error("The network was not added", Some(e.to_string())),
        };
        self.end(Some(reply), step).await;
    }

    async fn network_settings(mut self, reply: Reply<SetupStep>) {
        let Some((net, reply)) = self.network_of(reply).await else {
            return;
        };
        let Some(info) = self.ctx.ctrl.network(net) else {
            return;
        };
        let form = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "title": "Name", "minLength": 1, "maxLength": tr::LABEL_MAX, "default": info.name},
                "label": {"type": "string", "title": "Name other apps show", "maxLength": 32, "default": info.label,
                          "description": "The devices show it to other apps they are in (Apple Home, Google Home …)."},
            },
            "required": ["name"],
            "order": ["name", "label"],
        });
        let Some((input, reply)) = self
            .ask(reply, Step::form("Name and label of the network", None, form))
            .await
        else {
            return;
        };
        let name = field(&input, "name");
        if !name.is_empty()
            && name != info.name
            && let Err(e) = self.ctx.ctrl.rename_network(net, name)
        {
            self.end(Some(reply), Step::error("Not saved", Some(e.to_string())))
                .await;
            return;
        }
        let label = tr::clip(field(&input, "label"), 32);
        if label.is_empty() || label == info.label {
            self.end(Some(reply), Step::done("Saved", None)).await;
            return;
        }
        let ctrl = self.ctx.ctrl.clone();
        let progress = working(
            "Name and label of the network",
            "Telling the devices the new label…",
        );
        let Some(r) = self
            .working(Some(reply), progress, async move {
                ctrl.set_fabric_label(net, &label).await
            })
            .await
        else {
            return;
        };
        let step = match r {
            Ok(()) => Step::done(
                "Saved",
                Some("The devices that answer show the new label.".into()),
            ),
            Err(e) => Step::error("Not saved", Some(e.to_string())),
        };
        self.end(None, step).await;
    }

    async fn wifi(mut self, reply: Reply<SetupStep>) {
        let ssid = self.ctx.ctrl.wifi_ssid().unwrap_or_default();
        let mut note: Option<String> = None;
        let mut reply = reply;
        loop {
            let base = "A Wi-Fi device added over Bluetooth gets this Wi-Fi network. It is the same for every Matter \
                        network on this hub; leave the name empty to forget it.";
            let text = match note.take() {
                Some(n) => format!("{n}\n\n{base}"),
                None => base.to_owned(),
            };
            let form = json!({
                "type": "object",
                "properties": {
                    "ssid": {"type": "string", "title": "Wi-Fi name", "maxLength": SSID_MAX, "default": ssid},
                    "password": {"type": "string", "title": "Wi-Fi password", "format": "password", "maxLength": PASSWORD_MAX},
                },
                "order": ["ssid", "password"],
            });
            let Some((input, r)) = self
                .ask(reply, Step::form("Wi-Fi for new devices", Some(text), form))
                .await
            else {
                return;
            };
            let (name, password) = (
                field(&input, "ssid"),
                input.get("password").and_then(Json::as_str).unwrap_or(""),
            );
            if name.is_empty() {
                self.ctx.ctrl.clear_wifi_credentials();
                self.end(
                    Some(r),
                    Step::done("Forgotten", Some("No Wi-Fi is given to new devices.".into())),
                )
                .await;
                return;
            }
            if name.len() > SSID_MAX || password.chars().count() > PASSWORD_MAX {
                note = Some(format!(
                    "A Wi-Fi name has at most {SSID_MAX} bytes and a password {PASSWORD_MAX} characters."
                ));
                reply = r;
                continue;
            }
            self.ctx.ctrl.set_wifi_credentials(name, password);
            self.end(
                Some(r),
                Step::done("Saved", Some(format!("New Wi-Fi devices join “{name}”."))),
            )
            .await;
            return;
        }
    }

    /// The Thread network for new devices: one of the Thread module's networks, or a dataset
    /// entered by hand (for another border router, or without the Thread module).
    async fn thread(mut self, reply: Reply<SetupStep>) {
        let nets: Vec<th::ThreadNetwork> = self
            .ctx
            .thread
            .networks()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(th::ThreadNetwork::usable)
            .collect();
        if nets.is_empty() {
            self.thread_by_hand(reply).await;
            return;
        }
        let mut note: Option<String> = None;
        let mut reply = reply;
        loop {
            let stored = self.ctx.ctrl.thread_dataset();
            let now = match stored.as_deref() {
                None => "None is chosen yet.".to_owned(),
                Some(d) => match th::pick(&nets, Some(d)) {
                    Some(n) => format!("Now: “{}”.", n.title()),
                    None => "Now: a dataset entered by hand.".to_owned(),
                },
            };
            let base = format!(
                "A Thread device added over Bluetooth joins the Thread network chosen here. It is the same for every \
                 Matter network on this hub. {now}"
            );
            let text = match note.take() {
                Some(n) => format!("{n}\n\n{base}"),
                None => base,
            };
            let mut choices: Vec<Choice> = nets
                .iter()
                .map(|n| {
                    Choice::new(format!("net:{}", n.id), tr::clip(n.title(), tr::LABEL_MAX))
                        .text(Some(n.text()).filter(|t| !t.is_empty()))
                })
                .collect();
            choices.push(
                Choice::new("by_hand", "Enter a dataset by hand").text("For another Thread border router"),
            );
            if stored.is_some() {
                choices.push(Choice::new("forget", "Forget it").text("New devices get no Thread network"));
            }
            let step = Step::choice("Thread network for new devices", Some(text), choices);
            let Some((input, r)) = self.ask(reply, step).await else {
                return;
            };
            let picked = chosen(&input)
                .and_then(|c| c.strip_prefix("net:"))
                .and_then(|id| nets.iter().find(|n| n.id == id));
            match (chosen(&input), picked) {
                (Some("by_hand"), _) => {
                    self.thread_by_hand(r).await;
                    return;
                }
                (Some("forget"), _) => {
                    self.ctx.ctrl.clear_thread_dataset();
                    self.end(
                        Some(r),
                        Step::done(
                            "Forgotten",
                            Some("No Thread network is given to new devices.".into()),
                        ),
                    )
                    .await;
                    return;
                }
                (_, Some(n)) => match self.ctx.thread.dataset(&n.id).await {
                    Ok(Some(dataset)) => {
                        self.ctx.ctrl.set_thread_dataset(dataset);
                        let text = format!("New Thread devices join “{}”.", n.title());
                        self.end(Some(r), Step::done("Saved", Some(text))).await;
                        return;
                    }
                    Ok(None) => {
                        note = Some(format!("“{}” has no Thread credentials yet.", n.title()));
                        reply = r;
                    }
                    Err(e) => {
                        note = Some(format!(
                            "The credentials of “{}” could not be read: {e}.",
                            n.title()
                        ));
                        reply = r;
                    }
                },
                _ => reply = r,
            }
        }
    }

    async fn thread_by_hand(&mut self, reply: Reply<SetupStep>) {
        let mut note: Option<String> = None;
        let mut reply = reply;
        loop {
            let set = if self.ctx.ctrl.thread_dataset_set() {
                "A dataset is set."
            } else {
                "None is set."
            };
            let base = format!(
                "A Thread device added over Bluetooth joins this Thread network. Enter the Thread border router's \
                 active operational dataset as hex (on an OpenThread border router: ot-ctl dataset active -x). It is \
                 the same for every Matter network on this hub; leave it empty to forget it. {set}"
            );
            let text = match note.take() {
                Some(n) => format!("{n}\n\n{base}"),
                None => base,
            };
            let form = json!({
                "type": "object",
                "properties": {
                    "dataset": {"type": "string", "title": "Thread dataset", "maxLength": DATASET_MAX * 2, "pattern": "^([0-9A-Fa-f]{2})*$"},
                },
                "order": ["dataset"],
            });
            let Some((input, r)) = self
                .ask(
                    reply,
                    Step::form("Thread network for new devices", Some(text), form),
                )
                .await
            else {
                return;
            };
            let hex: String = field(&input, "dataset")
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if hex.is_empty() {
                self.ctx.ctrl.clear_thread_dataset();
                self.end(
                    Some(r),
                    Step::done(
                        "Forgotten",
                        Some("No Thread network is given to new devices.".into()),
                    ),
                )
                .await;
                return;
            }
            match crate::compat::hex_decode(&hex).filter(|d| d.len() <= DATASET_MAX && valid_dataset(d)) {
                Some(dataset) => {
                    self.ctx.ctrl.set_thread_dataset(dataset);
                    self.end(
                        Some(r),
                        Step::done(
                            "Saved",
                            Some("New Thread devices join this Thread network.".into()),
                        ),
                    )
                    .await;
                    return;
                }
                None => {
                    note = Some("That is not a Thread dataset: it needs the channel, the extended PAN id and the network key.".into());
                    reply = r;
                }
            }
        }
    }

    async fn remove_network(mut self, reply: Reply<SetupStep>) {
        let Some((net, reply)) = self.network_of(reply).await else {
            return;
        };
        let Some(info) = self.ctx.ctrl.network(net) else {
            return;
        };
        if self.ctx.ctrl.networks().len() <= 1 {
            self.end(
                Some(reply),
                Step::error(
                    "It stays",
                    Some("The last Matter network cannot be removed.".into()),
                ),
            )
            .await;
            return;
        }
        if info.nodes > 0 {
            let text = format!(
                "“{}” still has {} devices: remove them first.",
                info.name, info.nodes
            );
            self.end(Some(reply), Step::error("It stays", Some(text))).await;
            return;
        }
        let step = Step::choice(
            format!("Remove “{}”?", tr::clip(&info.name, tr::LABEL_MAX)),
            Some("Its keys are deleted for good.".into()),
            vec![Choice::new("remove", "Remove it"), Choice::new("keep", "Keep it")],
        );
        let Some((input, reply)) = self.ask(reply, step).await else {
            return;
        };
        let step = if chosen(&input) == Some("remove") {
            match self.ctx.ctrl.remove_network(net) {
                Ok(()) => Step::done("Removed", None),
                Err(e) => Step::error("It stays", Some(e.to_string())),
            }
        } else {
            Step::done("Kept", None)
        };
        self.end(Some(reply), step).await;
    }

    // -----------------------------------------------------------------------------------------
    // Devices

    /// The node a device conversation is for: the one HomeSM named, or one the person picks.
    async fn node_of(&mut self, reply: Reply<SetupStep>) -> Option<(u64, String, Reply<SetupStep>)> {
        let ctrl = self.ctx.ctrl.clone();
        if let Some(d) = self.device.clone() {
            return match tr::parse_device(&d).filter(|(_, n, _)| ctrl.node_status(*n).is_some()) {
                Some((net, n, _)) => Some((n, tr::device_id(net, n), reply)),
                None => {
                    let _ = reply.send(Err(RpcError::new(code::UNKNOWN_DEVICE, format!("no device {d}"))));
                    None
                }
            };
        }
        let (net, reply) = self.network_of(reply).await?;
        let choices: Vec<Choice> = ctrl
            .node_ids_of(net)
            .into_iter()
            .filter_map(|n| {
                ctrl.with_node(n, |node, s| {
                    let model = node
                        .text(0, cl::BASIC, at::basic::NODE_LABEL)
                        .filter(|l| !l.is_empty())
                        .or_else(|| node.text(0, cl::BASIC, at::basic::PRODUCT_NAME))
                        .map_or_else(|| format!("Matter device {n}"), |m| tr::clip(m, tr::LABEL_MAX));
                    Choice::new(tr::device_id(net, n), model).text(if s.available {
                        "answers"
                    } else {
                        "does not answer"
                    })
                })
            })
            .collect();
        if choices.is_empty() {
            self.end(
                Some(reply),
                Step::error("No devices", Some("This network has no devices yet.".into())),
            )
            .await;
            return None;
        }
        let mut reply = reply;
        loop {
            let (input, r) = self
                .ask(reply, Step::choice("Which device?", None, choices.clone()))
                .await?;
            if let Some((_, n, _)) = chosen(&input)
                .and_then(tr::parse_device)
                .filter(|(_, n, _)| ctrl.node_status(*n).is_some())
            {
                return Some((n, tr::device_id(net, n), r));
            }
            reply = r;
        }
    }

    fn model(&self, node: u64) -> String {
        self.ctx
            .ctrl
            .with_node(node, |n, _| {
                n.text(0, cl::BASIC, at::basic::PRODUCT_NAME)
                    .map(|m| tr::clip(m, tr::LABEL_MAX))
            })
            .flatten()
            .unwrap_or_else(|| "The device".into())
    }

    async fn share(mut self, reply: Reply<SetupStep>) {
        let Some((node, _, reply)) = self.node_of(reply).await else {
            return;
        };
        let ctrl = self.ctx.ctrl.clone();
        let model = self.model(node);
        if ctrl.network_of(node).is_some_and(|n| ctrl.network_stopped(n)) {
            self.end(Some(reply), stopped_network()).await;
            return;
        }
        if !ctrl.is_available(node) {
            let text = format!("{model} does not answer now; it can be shared once it does.");
            self.end(Some(reply), Step::error("Not shared", Some(text))).await;
            return;
        }
        let fabrics = |c: &Controller| {
            c.with_node(node, |n, _| {
                n.attribute(0, cl::OPERATIONAL_CREDENTIALS, at::COMMISSIONED_FABRICS)
                    .and_then(mtsm_tlv::Value::as_u64)
            })
            .flatten()
            .unwrap_or(0)
        };
        let before = fabrics(&ctrl);
        let mut events = Some(ctrl.events());
        let c = ctrl.clone();
        let progress = working("Share with another app", "Opening the device for another app…");
        let Some(opened) = self
            .working(Some(reply), progress, async move {
                c.open_commissioning_window(node, SHARE_WINDOW_S, 1000, None)
                    .await
            })
            .await
        else {
            return;
        };
        let codes = match opened {
            Ok(c) => c,
            Err(e) => {
                self.end(None, Step::error("Not shared", Some(commands::describe(&e))))
                    .await;
                return;
            }
        };
        let text = format!(
            "In the other app (Apple Home, Google Home, Alexa, SmartThings …), add a Matter device and enter this \
             code: {}. It works for {} minutes.",
            spaced_code(&codes.manual_code),
            SHARE_WINDOW_S / 60
        );
        let current = working("Share with another app", &text)
            .with_qr(codes.qr_code.clone(), "Scan it with the other app");
        self.later(current.clone());
        let until = Instant::now() + Duration::from_secs(u64::from(SHARE_WINDOW_S) + 10);
        let shared = loop {
            tokio::select! {
                _ = tokio::time::sleep_until(until) => break fabrics(&ctrl) > before,
                ev = next_event(&mut events) => {
                    if let Some(ControllerEvent::Attribute { node_id, key, .. }) = ev
                        && node_id == node
                        && key.0 == 0
                    {
                        if key.1 == cl::OPERATIONAL_CREDENTIALS && key.2 == at::COMMISSIONED_FABRICS && fabrics(&ctrl) > before {
                            break true;
                        }
                        let closed = key.1 == cl::ADMIN_COMMISSIONING
                            && key.2 == at::COMMISSIONING_WINDOW_STATUS
                            && ctrl
                                .with_node(node, |n, _| n.attribute(0, cl::ADMIN_COMMISSIONING, 0).and_then(mtsm_tlv::Value::as_u64))
                                .flatten()
                                == Some(0);
                        if closed {
                            break fabrics(&ctrl) > before;
                        }
                    }
                }
                input = self.inputs.recv() => match input {
                    None => return,
                    Some((i, r)) => {
                        if stopping(&i) {
                            let _ = ctrl
                                .invoke(node, 0, cl::ADMIN_COMMISSIONING, 0x02, mtsm_tlv::Value::structure([]), Some(mtsm_stack::im::DEFAULT_TIMED_MS), None)
                                .await;
                            self.end(Some(r), Step::done("Stopped", Some("The code no longer works.".into()))).await;
                            return;
                        }
                        self.answer(r, current.clone());
                    }
                },
            }
        };
        let step = if shared {
            Step::done(
                "Shared",
                Some(format!("{model} is in the other app too, and stays here.")),
            )
        } else {
            Step::done(
                "The code expired",
                Some("Start Share a device again for a new code.".into()),
            )
        };
        self.end(None, step).await;
    }

    async fn reconnect(mut self, reply: Reply<SetupStep>) {
        let Some(device) = self.device.clone() else {
            self.end(
                Some(reply),
                Step::error(
                    "Which device?",
                    Some("This conversation is started for one device.".into()),
                ),
            )
            .await;
            return;
        };
        let ctrl = self.ctx.ctrl.clone();
        let Some((_, node, _)) = tr::parse_device(&device).filter(|(_, n, _)| ctrl.node_status(*n).is_some())
        else {
            let _ = reply.send(Err(RpcError::new(
                code::UNKNOWN_DEVICE,
                format!("no device {device}"),
            )));
            return;
        };
        let model = self.model(node);
        if ctrl.network_of(node).is_some_and(|n| ctrl.network_stopped(n)) {
            self.end(Some(reply), stopped_network()).await;
            return;
        }
        if ctrl.is_available(node) {
            self.end(
                Some(reply),
                Step::done(
                    "It answers",
                    Some(format!("{model} answers: nothing needs doing.")),
                )
                .device(device),
            )
            .await;
            return;
        }
        let mut reply = Some(reply);
        loop {
            let text = format!(
                "Looking for {model} on the network and connecting to it again. Check that it has power; a Wi-Fi \
                 device needs the Wi-Fi, a Thread device a Thread border router that is on."
            );
            let progress = working("Bringing the device back", &text);
            let c = ctrl.clone();
            let mut events = c.events();
            let work = async move {
                let until = Instant::now() + RECONNECT_WAIT;
                let interview = c.interview(node);
                tokio::pin!(interview);
                let mut interviewing = true;
                loop {
                    tokio::select! {
                        r = &mut interview, if interviewing => {
                            if r.is_ok() {
                                return true;
                            }
                            interviewing = false;
                        }
                        ev = events.recv() => match ev {
                            Ok(ControllerEvent::Availability { node_id, available: true }) if node_id == node => return true,
                            Err(RecvError::Closed) => return c.is_available(node),
                            _ => {}
                        },
                        _ = tokio::time::sleep_until(until) => return c.is_available(node),
                    }
                }
            };
            let Some(back) = self.working(reply.take(), progress, work).await else {
                return;
            };
            if back {
                self.end(
                    None,
                    Step::done("It is back", Some(format!("{model} answers again."))).device(device),
                )
                .await;
                return;
            }
            let ask = Step::choice(
                "It did not answer",
                Some(format!(
                    "{model} did not answer within {} minutes. Switch it off and on again, or bring it closer to the \
                     Wi-Fi or a Thread border router, then search again.",
                    RECONNECT_WAIT.as_secs() / 60
                )),
                vec![Choice::new("again", "Search again"), Choice::new("stop", "Stop")],
            );
            self.later(ask);
            let Some((input, r)) = tokio::time::timeout(IDLE, self.inputs.recv())
                .await
                .ok()
                .flatten()
            else {
                return;
            };
            if chosen(&input) != Some("again") {
                self.end(Some(r), Step::done("Stopped", None)).await;
                return;
            }
            reply = Some(r);
        }
    }
}

/// The step for a conversation that needs the network running.
fn stopped_network() -> Step {
    Step::error(
        "The network is stopped",
        Some("Its devices are not reached while it is stopped. Start it on its page first.".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stopped_set_up_says_what_became_of_the_device() {
        let text = |joined| serde_json::to_string(&stopped_step(joined)).unwrap();
        assert!(text(false).contains("was not added"));
        assert!(text(true).contains("it is added"));
    }

    #[test]
    fn an_uncertified_device_is_named_as_one() {
        assert_eq!(added_text(Some("Plug"), &[]), "Plug is added and answers.");
        let t = added_text(None, &["its certificate has no known root".into()]);
        assert!(t.starts_with("The device is added and answers. "));
        assert!(t.contains("its certificate has no known root"), "{t}");
        assert!(t.ends_with("remove it."), "{t}");
    }

    #[test]
    fn codes_are_read_as_people_write_them() {
        assert_eq!(normalise_code(" 2497-011-2330 "), "24970112330");
        assert_eq!(normalise_code("MT:Y.K90Q1212T70648G00"), "MT:Y.K90Q1212T70648G00");
        assert_eq!(spaced_code("24970112330"), "2497-011-2330");
        assert!(mtsm_discovery::setup_payload::parse(&normalise_code("2497 011 2330")).is_ok());
    }

    #[test]
    fn a_dataset_needs_its_channel_pan_and_key() {
        let mut d = vec![0, 3, 0, 0, 15, 2, 8, 1, 2, 3, 4, 5, 6, 7, 8, 5, 16];
        d.extend([0xaa; 16]);
        assert!(valid_dataset(&d));
        assert!(!valid_dataset(&d[..d.len() - 1]));
        assert!(!valid_dataset(&d[..5]));
    }

    #[test]
    fn flow_ids_follow_the_protocol() {
        for f in flows() {
            assert!(
                f.id.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{}",
                f.id
            );
            assert!(f.title.chars().count() <= 60);
        }
    }
}
