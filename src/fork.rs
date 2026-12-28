// Copyright 2026 excavador
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The fork's additions to the BMC API: the firmware catalogue, the source
//! list, the update check and the thermal sensor.
//!
//! Upstream's handler builds ONE request per command and prints its
//! `response` key. That shape does not fit here. A catalogue is a table
//! assembled from several sources; an install is a choice made against a
//! listing; and every one of these first has to establish whether the board
//! is new enough to have the endpoint at all.
//!
//! The version gate is the part that earns its place. Without it a board one
//! release behind answers
//!
//! ```text
//! Invalid `type` parameter firmware_available
//! ```
//!
//! which names the query parameter tpi sent and tells the operator nothing.
//! The board already reports its own version through `about`, so one extra
//! GET turns that into a sentence with an action in it.

use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::request::Request;

/// Endpoints this fork added, with the bmcd release each first answered in.
///
/// A board is normally BEHIND the CLI, not ahead: the on-board tpi ships
/// inside the firmware and is always matched to its bmcd, while a
/// workstation tpi updates on its own schedule and points at whatever is on
/// the rack. Being behind is the ordinary case, so it gets a real message
/// rather than an error path.
pub const SINCE_FIRMWARE_CATALOGUE: &str = "2.8.0";
/// `type=firmware_slots` arrived with 2.4.0.
pub const SINCE_FIRMWARE_SLOTS: &str = "2.4.0";
/// `type=network` with `opt=get`: the switch ports' link state, since 2.4.0.
pub const SINCE_PORT_LINKS: &str = "2.4.0";
/// `type=node_info` is older, but a board names its bmcd version in `about`
/// only from 2.3.5, so an older one cannot be told apart.
pub const SINCE_NODE_INFO: &str = "2.3.5";
/// `type=firmware_unstage`: cancelling a staged update.
pub const SINCE_FIRMWARE_UNSTAGE: &str = "2.51.0";
pub const SINCE_THERMAL: &str = "2.5.0";
/// The hostname and the time servers arrived together.
pub const SINCE_HOSTNAME: &str = "2.13.0";
pub const SINCE_NTP: &str = "2.13.0";
pub const SINCE_CONFIG: &str = "2.14.0";
/// `health` has been in the daemon since 2.15.0.
pub const SINCE_HEALTH: &str = "2.15.0";
/// The microSD listing arrived with 2.34.0.
pub const SINCE_SDCARD_FILES: &str = "2.34.0";
/// `/network/address`: the board's own address, applied then confirmed.
pub const SINCE_ADDRESS: &str = "2.38.0";
/// `/otlp`: export of log records over OTLP/HTTP.
pub const SINCE_OTLP: &str = "2.60.0";

/// What the board says about itself.
#[derive(Debug, Clone, Deserialize)]
pub struct About {
    #[serde(default)]
    pub bmcd_version: String,
    #[serde(default)]
    pub kernel: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub buildroot: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub board_model: String,
}

/// How a candidate compares with what is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Relation {
    Current,
    Newer,
    Older,
    Unknown,
}

impl Relation {
    /// A single character, so a listing stays readable at a glance without
    /// colour -- this runs over SSH into a rack as often as in a terminal
    /// that can render it.
    pub fn marker(self) -> char {
        match self {
            Relation::Current => '=',
            Relation::Newer => '^',
            Relation::Older => 'v',
            Relation::Unknown => '?',
        }
    }
}

/// How much is known about an image's integrity. Three genuinely different
/// things, and a listing that renders them alike is worse than one that
/// omits them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    /// A checksum published by the release and verified on download.
    Verified,
    /// TLS only: the publisher ships no checksums at all.
    Tls,
    /// A local file, whose provenance is whatever put it there.
    Unverified,
}

impl Trust {
    pub fn label(self) -> &'static str {
        match self {
            Trust::Verified => "verified",
            Trust::Tls => "tls-only",
            Trust::Unverified => "unverified",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Candidate {
    pub version: String,
    pub relation: Relation,
    #[serde(default)]
    pub prerelease: bool,
    pub trust: Trust,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SourceCatalog {
    pub id: String,
    pub label: String,
    /// How the board reaches this source. It decides how an install is posted
    /// -- a file already on the board is staged through the transfer
    /// endpoint, not through `firmware_install` -- so it is read, not
    /// decorative. Optional because a daemon older than the catalogue would
    /// omit it; the version gate makes that unreachable, and `None` then
    /// means "not local", which is the safe reading.
    #[serde(default)]
    pub kind: Option<SourceKind>,
    pub location: String,
    #[serde(default)]
    pub candidates: Vec<Candidate>,
    /// A source that could not be reached. Reported per source, never as a
    /// whole-request failure: one unreachable mirror must not hide the
    /// versions the other sources can offer.
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Catalog {
    /// The previous answers, with a re-poll running behind them. Absent from
    /// a settled catalogue and from any daemon older than 2.11.0.
    #[serde(default)]
    pub refreshing: bool,
    #[serde(default)]
    pub checked_at: String,
    /// How long ago the daemon last polled the sources. It sends this; we
    /// ignored it, which is why `firmware list` could print a listing half an
    /// hour old and look exactly like a fresh one.
    #[serde(default)]
    pub age_seconds: u64,
    #[serde(default)]
    pub running: String,
    #[serde(default)]
    pub sources: Vec<SourceCatalog>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Github,
    Http,
    Local,
}

impl SourceKind {
    pub fn label(self) -> &'static str {
        match self {
            SourceKind::Github => "github",
            SourceKind::Http => "http",
            SourceKind::Local => "local",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub kind: SourceKind,
    pub label: String,
    pub location: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sources {
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateCheck {
    #[serde(default)]
    pub running: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub update_available: bool,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Compares two dotted versions numerically.
///
/// String comparison gets this wrong at exactly the point it matters:
/// "2.10.0" sorts BEFORE "2.9.0" as text, so a board on 2.9.0 would be told
/// it satisfies a 2.10.0 requirement. Non-numeric components compare as 0,
/// which is right for the shapes bmcd emits and harmless otherwise.
fn version_at_least(have: &str, want: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> {
        v.trim_start_matches('v')
            .split(['.', '-', '+'])
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };

    let (h, w) = (parts(have), parts(want));
    for i in 0..h.len().max(w.len()) {
        let (a, b) = (
            h.get(i).copied().unwrap_or(0),
            w.get(i).copied().unwrap_or(0),
        );
        if a != b {
            return a > b;
        }
    }

    true
}

/// Refuses a command the board is too old to serve, and says what to do.
pub fn require(about: &About, command: &str, since: &str) -> Result<()> {
    if about.bmcd_version.is_empty() {
        // An `about` without a version is an old board too -- the field
        // predates the fork, but a board that does not answer it at all is
        // not one that will answer the catalogue.
        bail!(
            "this board did not report a bmcd version, so it is older than {since}; \
             `tpi {command}` needs bmcd {since} or newer"
        );
    }

    if !version_at_least(&about.bmcd_version, since) {
        bail!(
            "this board runs bmcd {}; `tpi {command}` needs {since} or newer -- \
             upgrade the firmware first (`tpi firmware check`)",
            about.bmcd_version
        );
    }

    Ok(())
}

/// One legacy call. `opt` is `get` or `set`; the pairs are the rest of the
/// query. `Request::send` consumes itself, so each call builds a fresh one.
pub async fn call(
    request: &Request,
    client: &Client,
    opt: &str,
    pairs: &[(&str, &str)],
) -> Result<serde_json::Value> {
    let mut req = request.to_get()?;
    {
        let url = req.url_mut();
        let mut q = url.query_pairs_mut();
        q.append_pair("opt", opt);
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
    }

    unwrap(req, client, label_of(pairs), None)
        .await
        .map(crate::sanitize::json)
}

/// One GET against the legacy API, returning the `response` payload.
pub async fn get(
    request: &Request,
    client: &Client,
    pairs: &[(&str, &str)],
) -> Result<serde_json::Value> {
    call(request, client, "get", pairs).await
}

/// One `opt=set` against the legacy API.
pub async fn set(
    request: &Request,
    client: &Client,
    pairs: &[(&str, &str)],
) -> Result<serde_json::Value> {
    call(request, client, "set", pairs).await
}

/// What to call this request when it fails. The legacy API names its
/// operations in `type`, and a message that says which one is worth more than
/// the status line.
fn label_of<'a>(pairs: &[(&'a str, &'a str)]) -> &'a str {
    pairs
        .iter()
        .find(|(k, _)| *k == "type")
        .map(|(_, v)| *v)
        .unwrap_or("request")
}

/// Whether a board's answer means "this daemon has not got that path".
///
/// Two ways it can. A future daemon may route these paths and answer 404.
/// Today's does not: bmcd serves the web interface from the same listener and
/// falls back to `index.html` for anything it does not route, including an
/// unmatched path inside `/api/bmc`, so an older board answers **200 with a
/// page of HTML** and the only symptom is JSON that will not parse.
///
/// Both count. Narrowing this to the status would make the command fail with
/// a page of markup quoted at the operator instead of one sentence.
///
/// A `404` in bmcd's own `response` envelope is neither: the endpoint is there
/// and says that the thing asked for is not, as for an unknown SSH key.
fn endpoint_is_absent(status: reqwest::StatusCode, body: Option<&serde_json::Value>) -> bool {
    match body {
        None => true,
        Some(body) => status == reqwest::StatusCode::NOT_FOUND && body.get("response").is_none(),
    }
}

/// One call against a path of the fork's own, rather than the legacy
/// `opt=`/`type=` dispatcher.
///
/// A `404` is translated, because the literal one is unhelpful: on a board
/// whose daemon predates the endpoint it is the only symptom, and "not found"
/// reads as a mistyped command rather than an old board.
///
/// This is why there is no version gate here as there is on the legacy
/// commands. A gate costs a round-trip to read `about` and has to name a
/// version that does not exist yet while the daemon change is unreleased; the
/// board's own answer is free and cannot be wrong.
pub async fn call_path(
    request: &Request,
    client: &Client,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
    what: &str,
) -> Result<serde_json::Value> {
    call_path_unsanitized(request, client, method, path, body, what)
        .await
        .map(crate::sanitize::json)
}

/// The daemon's path for changing a local account's password.
pub const PASSWORD_PATH: &str = "access/password";

/// How long the board may take to answer a password change.
const PASSWORD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// What is true after a password change that got no usable answer.
const MAYBE_CHANGED: &str = "The password MAY have been changed. tpi does not send it again: try \
                             to log in with the new password, then with the old one.";

/// Ask the board to change a password. Sent once. Every error says whether
/// the password can have changed.
///
/// Not [`call_path`]: success is 204 with no body, which that reads as an
/// endpoint the board has not got.
pub async fn change_password(
    request: &Request,
    client: &Client,
    username: &str,
    current: &str,
    new: &str,
) -> Result<()> {
    let body = serde_json::json!({
        "username": username,
        "current_password": current,
        "new_password": new,
    });
    let mut req = request.to_path(reqwest::Method::POST, PASSWORD_PATH, Some(&body))?;
    *req.timeout_mut() = Some(PASSWORD_TIMEOUT);
    // No second login and POST. A redirect is not followed either: the client
    // of this command has that off.
    req.send_once();

    let response = match req.send(client.clone()).await {
        Ok(response) => response,
        // No connection, so nothing left this machine.
        Err(error)
            if error
                .downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest::Error::is_connect) =>
        {
            return Err(error.context("password: nothing was changed"));
        }
        Err(error) => return Err(error.context(format!("password: no answer. {MAYBE_CHANGED}"))),
    };

    let status = response.status();
    let wait = crate::request::retry_after(response.headers());
    if status == reqwest::StatusCode::NO_CONTENT {
        return Ok(());
    }
    // The status is enough from here on; a body that cannot be read is one
    // that says nothing.
    let bytes = response.bytes().await.unwrap_or_default();
    let parsed: Option<serde_json::Value> = serde_json::from_slice(&bytes).ok();

    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        bail!("password: too many wrong passwords; try again {wait}. Nothing was changed.");
    }
    // An old daemon serves its web page with 200. HTML with another status is a
    // gateway's or an error page, and says nothing about the firmware.
    let web_page = status == reqwest::StatusCode::OK && bytes.trim_ascii_start().starts_with(b"<");
    if web_page
        || (status == reqwest::StatusCode::NOT_FOUND && endpoint_is_absent(status, parsed.as_ref()))
    {
        bail!(
            "password: this board's daemon has no {PASSWORD_PATH}. Its firmware is too old: \
             `tpi firmware check` will say whether an update is available. Nothing was changed."
        );
    }
    if status.is_success() {
        // The board answers 204. Anything else is not from this endpoint.
        bail!("password: an unexpected answer ({status}). {MAYBE_CHANGED}");
    }

    // Only the board's sentence, never the raw body, and not one that
    // repeats a password.
    let sentence = parsed
        .as_ref()
        .and_then(|body| refusal(status, body, "password"))
        .map(|error| error.to_string())
        .filter(|text| !text.contains(new) && (current.is_empty() || !text.contains(current)))
        .unwrap_or_else(|| format!("password: the board answered {status}"));
    if status.is_client_error() {
        bail!("{sentence}. Nothing was changed.");
    }
    bail!("{sentence}. {MAYBE_CHANGED}")
}

/// [`call_path`] with the board's strings as they came, for a caller that
/// shows control characters escaped instead of dropping them. Nothing from it
/// may reach the terminal as it is.
pub async fn call_path_unsanitized(
    request: &Request,
    client: &Client,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
    what: &str,
) -> Result<serde_json::Value> {
    let req = request.to_path(method, path, body)?;
    unwrap(req, client, what, Some(path)).await
}

/// The board is still on the password it shipped with.
///
/// Recognised by the problem document's own title rather than by the status,
/// because 403 is also what a wrong password and a refused switch
/// confirmation answer, and those want their own words. The words to print
/// are that document's `detail`: bmcd's reason. A legacy `response` envelope
/// is not this gate, and is left for the caller.
fn factory_password_refusal(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
) -> Option<String> {
    if status != reqwest::StatusCode::FORBIDDEN {
        return None;
    }
    if body.get("response").is_some() {
        return None;
    }
    let title = body.get("title").and_then(|t| t.as_str())?;
    if !title.contains("factory password") {
        return None;
    }
    body.get("detail")
        .and_then(|d| d.as_str())
        .map(str::to_owned)
}

/// A board's refusal: its sentence, and the status it came with.
///
/// Prints as the sentence alone, exactly as the plain `bail!` it replaces did.
/// The status is kept so that a caller which knows what a particular 409 means
/// can say more, by `downcast_ref` on the error, without reading the status
/// back out of text.
#[derive(Debug)]
pub struct Refusal {
    pub status: reqwest::StatusCode,
    message: String,
}

impl Refusal {
    pub fn new(status: reqwest::StatusCode, message: String) -> Self {
        Self { status, message }
    }

    /// The board's sentence, with the command prefix.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refusal {}

async fn unwrap(
    req: Request,
    client: &Client,
    what: &str,
    // Set for a call against one of the fork's own paths. A 404 there means
    // the daemon predates the endpoint, and the literal "not found" reads as
    // a mistyped command rather than an old board.
    path: Option<&str>,
) -> Result<serde_json::Value> {
    let resp = req.send(client.clone()).await?;
    let status = resp.status();

    let bytes = resp.bytes().await?;

    let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&bytes);

    // A BOARD TOO OLD FOR ONE OF THE FORK'S PATHS DOES NOT ANSWER 404.
    //
    // bmcd serves the web interface from the same listener and falls back to
    // `index.html` for anything it does not route -- including an unmatched
    // path inside `/api/bmc`, because the scope has no default service of its
    // own. So the board answers **200 with a page of HTML**, and the only
    // symptom is JSON that will not parse.
    //
    // Both are checked. The status, because a future daemon may route these
    // paths properly and answer 404; the parse, because today's does not.
    // Either way the honest reading is the same: this board has not got it.
    if let Some(path) = path {
        if endpoint_is_absent(status, parsed.as_ref().ok()) {
            bail!(
                "{what}: this board's daemon has no {path}. That endpoint arrived in a \
                 later release -- `tpi firmware check` will say whether one is available."
            );
        }
    }

    let body: serde_json::Value = parsed.with_context(|| {
        format!(
            "{what}: {} returned something that is not JSON:\n{}",
            status,
            String::from_utf8_lossy(&bytes)
        )
    })?;

    if let Some(error) = refusal(status, &body, what) {
        return Err(error);
    }

    // The legacy API wraps an answer as `{"response":[{"result": ...}]}`, and
    // it is the `result` a caller wants. Returning the array instead was a
    // real bug and a quiet one: serde will deserialise a struct from a
    // sequence, taking the elements as the fields in order, so `About` read
    // the single `{"result": …}` map as its first field and failed with
    // "invalid type: map, expected a string". Every fork command begins with
    // the version gate, which reads `about`, so every one of them failed
    // against a real board -- and none of them had been run against one.
    //
    // Not every endpoint uses the wrapper: the transfer endpoint answers with
    // a bare `{"handle": N}`. So unwrap when the shape is there and pass the
    // body through when it is not. A `response` key that is not a non-empty
    // array is a malformed envelope, and that is an error rather than a
    // success that hands the caller the wrong value.
    opened_envelope(body)
}

/// Why a non-success response failed, or `None` when the status is a success.
///
/// Shared with the legacy command path, which used to ignore the status.
/// A problem+json `detail` is the message when there is no `response` key,
/// which is what a factory-password board sends. The legacy envelope keeps
/// its sentence in `result`.
pub(crate) fn refusal(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
    what: &str,
) -> Option<anyhow::Error> {
    if status.is_success() {
        return None;
    }

    // The factory gate is 403 problem+json: the title names the factory
    // password and the reason is `detail`, with no `response` key. Print
    // that reason. A paragraph of our own would hide the instruction bmcd
    // sent, and the missing key used to be reported as the error.
    if let Some(message) = factory_password_refusal(status, body) {
        return Some(anyhow::anyhow!("{what}: {message}"));
    }

    // A refusal in `application/problem+json` puts its sentence in `detail`.
    // Without this the fallback prints the whole object, message escaped and
    // buried. When a `response` key is also present, that envelope is the
    // legacy shape and its sentence is in `result` instead.
    if body.get("response").is_none() {
        if let Some(detail) = body.get("detail").and_then(|d| d.as_str()) {
            return Some(Refusal::new(status, format!("{what}: {detail}")).into());
        }
    }

    // bmcd puts its refusal in the body; the status alone ("400 Bad
    // Request") is never the useful half.
    let detail = body
        .get("response")
        .and_then(|r| r.as_array())
        .and_then(|items| items.first())
        .and_then(|first| first.get("result").or(Some(first)))
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .or_else(|| {
            body.get("response")
                .and_then(|r| r.as_str())
                .map(str::to_owned)
        })
        .or_else(|| {
            body.get("detail")
                .and_then(|d| d.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| body.to_string());
    Some(Refusal::new(status, format!("{what}: {detail}")).into())
}

/// The first entry of a legacy `response` array.
///
/// A missing key, a value that is not an array, or an empty array is an
/// error. Callers used to panic on those.
pub(crate) fn response_entry(body: &serde_json::Value) -> Result<&serde_json::Value> {
    let response = body
        .get("response")
        .context("expected 'response' key in JSON payload")?;
    let items = response
        .as_array()
        .context("API error: `response` is not an array")?;
    items.first().context("API error: `response` is empty")
}

/// Unwrap a success body. A missing `response` key is the bare payload some
/// endpoints return. A `response` key that is not a non-empty array used to
/// come back as `Ok`; it is a malformed envelope.
fn opened_envelope(body: serde_json::Value) -> Result<serde_json::Value> {
    let Some(response) = body.get("response").cloned() else {
        return Ok(body);
    };
    let Some(first) = response.as_array().and_then(|items| items.first().cloned()) else {
        bail!("the board returned a response that is not a JSON envelope");
    };
    Ok(first
        .get("result")
        .cloned()
        // An entry with no `result` is the shape `opt=set` returns for a
        // plain acknowledgement; hand back the entry rather than nothing.
        .unwrap_or(first))
}

pub async fn about(request: &Request, client: &Client) -> Result<About> {
    let v = get(request, client, &[("type", "about")]).await?;
    serde_json::from_value(v).context("parsing the board's `about` payload")
}

pub async fn catalog(request: &Request, client: &Client, refresh: bool) -> Result<Catalog> {
    let mut pairs: Vec<(&str, &str)> = vec![("type", "firmware_available")];
    if refresh {
        pairs.push(("refresh", "1"));
    }
    let v = get(request, client, &pairs).await?;
    serde_json::from_value(v).context("parsing the firmware catalogue")
}

/// The A/B slots, as raw JSON.
///
/// Untyped on purpose: `firmware list` reads two fields out of it to say what
/// is staged and how the last boot went, and giving those a type here would
/// mean a struct that has to track every field the daemon adds in order to
/// keep reading the two that matter.
pub async fn slots(request: &Request, client: &Client) -> Result<serde_json::Value> {
    get(request, client, &[("type", "firmware_slots")]).await
}

pub async fn sources(request: &Request, client: &Client) -> Result<Sources> {
    let v = get(request, client, &[("type", "firmware_sources")]).await?;
    serde_json::from_value(v).context("parsing the firmware source list")
}

/// The stable channel's update check.
///
/// The daemon answers per channel -- `{checked_at, error, stable: {…}, edge:
/// {…}}` -- and this used to deserialise the outer object straight into
/// `UpdateCheck`, whose fields are all `#[serde(default)]`. So it "succeeded"
/// with everything empty and `firmware check` printed " is current": a
/// missing version rendered as a blank, and no error anywhere. `default` on
/// every field is what turned a shape mismatch into silence.
///
/// Stable is the channel a board follows unless told otherwise; `edge` is
/// read only to report it when the two disagree.
pub async fn update_check(request: &Request, client: &Client) -> Result<UpdateCheck> {
    let v = get(request, client, &[("type", "update_check")]).await?;

    // A whole-request error sits outside the channels.
    if let Some(error) = v.get("error").and_then(|e| e.as_str()) {
        return Ok(UpdateCheck {
            error: Some(error.to_string()),
            ..Default::default()
        });
    }

    let channel = v
        .get("stable")
        .or_else(|| v.get("edge"))
        .ok_or_else(|| anyhow::anyhow!("the update check named no channel"))?;

    serde_json::from_value(channel.clone()).context("parsing the update check")
}

#[cfg(test)]
mod tests {
    use super::factory_password_refusal;
    use reqwest::StatusCode;
    use serde_json::json;

    fn problem(title: &str) -> serde_json::Value {
        json!({"type": "about:blank", "title": title, "status": 403, "detail": "..."})
    }

    #[test]
    fn a_factory_board_is_recognised_by_what_it_says() {
        let body = problem("This board is still using its factory password");
        let message =
            factory_password_refusal(StatusCode::FORBIDDEN, &body).expect("that is the one");
        let detail = body["detail"].as_str().expect("detail");
        assert_eq!(message, detail);
        assert!(!message.contains("quick-start guide"), "{message}");
    }

    /// 403 is also what a wrong password and a refused switch confirmation
    /// answer, and each wants its own words. Matching on the status alone
    /// would have told somebody confirming a switch change from the board's
    /// console to go and change their password.
    #[test]
    fn another_403_is_left_alone() {
        assert!(factory_password_refusal(
            StatusCode::FORBIDDEN,
            &problem("A confirmation from the board itself proves nothing"),
        )
        .is_none());
        assert!(factory_password_refusal(StatusCode::FORBIDDEN, &json!({})).is_none());
        assert!(factory_password_refusal(
            StatusCode::BAD_REQUEST,
            &problem("This board is still using its factory password"),
        )
        .is_none());
    }

    use super::*;

    /// The comparison that string ordering gets wrong, and the reason this
    /// is not a `>=` on `&str`: as text "2.10.0" < "2.9.0", so a board on
    /// 2.9.0 would be told it satisfied a 2.10.0 requirement and would then
    /// fail with the unreadable error the gate exists to replace.
    #[test]
    fn two_ten_is_newer_than_two_nine() {
        assert!(version_at_least("2.10.0", "2.9.0"));
        assert!(!version_at_least("2.9.0", "2.10.0"));
        assert!("2.10.0" < "2.9.0", "the string comparison this replaces");
    }

    #[test]
    fn equal_versions_satisfy_the_requirement() {
        assert!(version_at_least("2.9.0", "2.9.0"));
        assert!(version_at_least("v2.9.0", "2.9.0"));
    }

    #[test]
    fn shorter_versions_pad_with_zero() {
        assert!(version_at_least("3", "2.9.0"));
        assert!(!version_at_least("2.9", "2.9.1"));
        assert!(version_at_least("2.9.0", "2.9"));
    }

    fn board(version: &str) -> About {
        About {
            bmcd_version: version.to_string(),
            kernel: String::new(),
            version: String::new(),
            buildroot: String::new(),
            hostname: String::new(),
            board_model: String::new(),
        }
    }

    /// The message has to name the board's version, the requirement and the
    /// next action -- that is the whole reason the gate exists rather than
    /// letting bmcd answer "Invalid `type` parameter".
    #[test]
    fn an_old_board_is_refused_with_something_actionable() {
        let err = require(&board("2.7.0"), "firmware list", SINCE_FIRMWARE_CATALOGUE)
            .expect_err("2.7.0 must not satisfy 2.8.0");
        let text = err.to_string();

        assert!(
            text.contains("2.7.0"),
            "must name what the board runs: {text}"
        );
        assert!(text.contains("2.8.0"), "must name what is required: {text}");
        assert!(
            text.contains("firmware list"),
            "must name the command: {text}"
        );
        assert!(text.contains("upgrade"), "must say what to do: {text}");
    }

    /// `firmware unstage` needs the daemon that has `firmware_unstage`; an
    /// older one would answer "Invalid `type` parameter".
    #[test]
    fn unstage_is_refused_by_a_board_that_does_not_have_it() {
        assert!(require(&board("2.50.1"), "firmware unstage", SINCE_FIRMWARE_UNSTAGE).is_err());
        assert!(require(&board("2.51.0"), "firmware unstage", SINCE_FIRMWARE_UNSTAGE).is_ok());
    }

    #[test]
    fn a_new_enough_board_passes() {
        assert!(require(&board("2.9.0"), "firmware list", SINCE_FIRMWARE_CATALOGUE).is_ok());
        assert!(require(&board("2.8.0"), "firmware list", SINCE_FIRMWARE_CATALOGUE).is_ok());
    }

    /// A board too old to report a version is too old for every one of these
    /// commands, and saying so beats a confusing parse error.
    #[test]
    fn a_board_with_no_version_is_refused() {
        assert!(require(&board(""), "firmware list", SINCE_FIRMWARE_CATALOGUE).is_err());
    }

    /// The case that actually happens. An older board answers a path it does
    /// not route with 200 and the web interface's own index page, because
    /// bmcd serves both from one listener and falls back to `index.html`.
    /// Read as a status alone, that is a success carrying markup.
    #[test]
    fn a_page_of_html_with_a_200_means_the_daemon_has_not_got_it() {
        assert!(endpoint_is_absent(reqwest::StatusCode::OK, None));
    }

    /// And the case a later daemon may produce instead.
    #[test]
    fn a_404_means_the_same_thing() {
        let body = json!({"title":"Not Found"});
        assert!(endpoint_is_absent(
            reqwest::StatusCode::NOT_FOUND,
            Some(&body)
        ));
    }

    /// The daemon's own 404, for a thing it does not have.
    #[test]
    fn a_404_in_the_daemons_envelope_is_a_refusal() {
        let body = json!({"response":[{"result":"no key with that fingerprint"}]});
        assert!(!endpoint_is_absent(
            reqwest::StatusCode::NOT_FOUND,
            Some(&body)
        ));
    }

    /// A refusal is not an absence. The board understood the request and said
    /// no, in JSON, with a reason worth printing.
    #[test]
    fn a_json_refusal_is_not_an_absent_endpoint() {
        let body = json!({"response":[{"result":"no"}]});
        assert!(!endpoint_is_absent(
            reqwest::StatusCode::BAD_REQUEST,
            Some(&body)
        ));
    }

    #[test]
    fn a_non_success_status_is_an_error() {
        let body = json!({"response":[{"result":"node is busy"}]});
        let err = refusal(StatusCode::CONFLICT, &body, "power").expect("refused");
        let text = err.to_string();
        assert!(text.contains("node is busy"), "{text}");
        assert!(err.downcast_ref::<Refusal>().is_some());
        assert!(refusal(StatusCode::OK, &body, "power").is_none());
    }

    /// The factory gate answers 403 problem+json, with the reason in `detail`
    /// and no `response` key. The legacy path used to say the key was missing.
    #[test]
    fn a_problem_without_a_response_key_uses_detail() {
        let body = json!({
            "title": "Forbidden",
            "status": 403,
            "detail": "change the password first"
        });
        let err = refusal(StatusCode::FORBIDDEN, &body, "power").expect("refused");
        let text = err.to_string();
        assert!(text.contains("change the password first"), "{text}");
        assert!(!text.contains("expected 'response'"), "{text}");
    }

    #[test]
    fn a_factory_password_board_is_explained() {
        let body = problem("This board is still using its factory password");
        let detail = body["detail"].as_str().expect("detail");
        let err = refusal(StatusCode::FORBIDDEN, &body, "power").expect("refused");
        let text = err.to_string();
        assert_eq!(text, format!("power: {detail}"));
        assert!(!text.contains("quick-start guide"), "{text}");
        assert!(!text.contains("expected 'response'"), "{text}");
        assert!(err.downcast_ref::<Refusal>().is_none());
    }

    /// bmcd's factory gate: 403 problem+json, a title about the factory
    /// password, the reason in `detail`, and no `response` key. The printed
    /// sentence is that detail. The local paragraph is not substituted.
    #[test]
    fn a_factory_gate_prints_bmcd_detail() {
        let detail = "Change it from the interface, or POST /api/bmc/access/password.";
        let body = json!({
            "type": "about:blank",
            "title": "This board is still using its factory password",
            "status": 403,
            "detail": detail,
        });
        assert!(body.get("response").is_none());
        let err = refusal(StatusCode::FORBIDDEN, &body, "power").expect("refused");
        let text = err.to_string();
        assert_eq!(text, format!("power: {detail}"));
        assert!(
            detail.contains("quick-start guide") || !text.contains("quick-start guide"),
            "{text}"
        );
        assert!(!text.contains("expected 'response'"), "{text}");
    }

    #[test]
    fn a_normal_envelope_yields_the_result() {
        let body = json!({"response":[{"result":"ok"}]});
        assert_eq!(opened_envelope(body).unwrap(), json!("ok"));
    }

    #[test]
    fn a_body_without_a_response_key_is_the_payload() {
        let body = json!({"handle": 7});
        assert_eq!(opened_envelope(body).unwrap(), json!({"handle": 7}));
    }

    #[test]
    fn a_malformed_envelope_is_not_ok() {
        let empty = opened_envelope(json!({"response":[]})).unwrap_err();
        assert!(empty.to_string().contains("not a JSON envelope"));
        let text = opened_envelope(json!({"response":"ok"})).unwrap_err();
        assert!(text.to_string().contains("not a JSON envelope"));
        let missing = response_entry(&json!({"detail":"no"})).unwrap_err();
        assert!(missing.to_string().contains("expected 'response'"));
        let not_array = response_entry(&json!({"response":"ok"})).unwrap_err();
        assert!(not_array.to_string().contains("not an array"));
        let empty_entry = response_entry(&json!({"response":[]})).unwrap_err();
        assert!(empty_entry.to_string().contains("empty"));
    }

    /// `opt` and the pairs are the query. A set is posted; the wrapper's
    /// `result` is what comes back, without the control characters in it.
    #[tokio::test]
    async fn call_sends_opt_and_the_pairs_and_returns_the_result() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::sync::{Arc, Mutex};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut length = 0usize;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap();
                        }
                    }
                }
                let mut body = vec![0u8; length];
                reader.read_exact(&mut body).unwrap();
                let line = line.trim().to_owned();
                let payload = if line.contains("/authenticate") {
                    r#"{"id":"token"}"#
                } else {
                    r#"{"response":[{"result":"o\u001bk"}]}"#
                };
                log.lock().unwrap().push(line);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                    payload.len()
                );
            }
        });

        let mut request = Request::new(
            host,
            crate::cli::ApiVersion::V1,
            (Some("root".into()), Some("secret".into())),
            "test",
        )
        .unwrap();
        request.allow_cleartext_auth();
        // `Client::new` needs a provider even for plain HTTP. The binary
        // installs ring before it builds a client; this test does the same.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let value = call(
            &request,
            &Client::new(),
            "set",
            &[("type", "power"), ("node1", "1")],
        )
        .await
        .unwrap();
        assert_eq!(value, serde_json::json!("ok"));
        let calls = seen.lock().unwrap().clone();
        assert_eq!(
            calls
                .iter()
                .find(|line| line.contains("opt=set"))
                .map(String::as_str),
            Some("POST /api/bmc?opt=set&type=power&node1=1 HTTP/1.1")
        );
    }
}
