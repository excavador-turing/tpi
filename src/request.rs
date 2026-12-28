// Copyright 2023 Turing Machines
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

//! Wrapper for `reqwest::Request` that asks for authentication if needed.

use std::fs;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use reqwest::header::{HeaderValue, USER_AGENT};
use reqwest::multipart::Form;
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use url::Url;

use crate::cache::{endpoint_key, private_dir, write_private};
use crate::cli::ApiVersion;
use crate::prompt;

pub struct Request {
    host: String,
    ver: ApiVersion,
    creds: (Option<String>, Option<String>),
    /// `-a v1` is plain HTTP. Login stays refused until the operator sets this.
    allow_cleartext: bool,
    /// Certificate checks are off, so the token cache must not be read or written.
    skip_token_cache: bool,
    /// Bearer from a login while verification is off. Clones share it for the
    /// rest of the process. It is not written to the token cache, and a token
    /// already in that cache is not copied here.
    bearer: Arc<Mutex<Option<String>>>,
    /// The account and password a login uses instead of prompting, when the
    /// command already holds them (`tpi password`). The cached token is then
    /// not used.
    login_with: Option<(String, String)>,
    /// A 401 to this request is the answer: it is not logged in and sent again.
    once: bool,
    inner: reqwest::Request,
    multipart: Option<Form>,
}

impl Request {
    pub fn new(
        host: String,
        ver: ApiVersion,
        creds: (Option<String>, Option<String>),
        user_agent: &str,
    ) -> Result<Self> {
        let url = url_from_host(&host, ver.scheme())?;
        let mut inner = reqwest::Request::new(Method::GET, url);
        inner
            .headers_mut()
            .insert(USER_AGENT, HeaderValue::from_str(user_agent)?);

        Ok(Self {
            host,
            ver,
            creds,
            allow_cleartext: false,
            skip_token_cache: false,
            bearer: Arc::new(Mutex::new(None)),
            login_with: None,
            once: false,
            inner,
            multipart: None,
        })
    }

    /// The user name and password given for the login, if any.
    pub fn given_credentials(&self) -> (Option<&str>, Option<&str>) {
        (self.creds.0.as_deref(), self.creds.1.as_deref())
    }

    /// Log in as `user` with `password` before the first request, in every
    /// build, and use neither the saved token nor the local one. The token of
    /// this login is kept for this run and not written down.
    pub fn login_as(&mut self, user: &str, password: &str) {
        self.login_with = Some((user.to_owned(), password.to_owned()));
    }

    /// Send this request one time: a 401 comes back as it is.
    pub fn send_once(&mut self) {
        self.once = true;
    }

    /// Refuse plain HTTP, as a login does, before a password is asked for.
    pub fn check_cleartext(&self) -> Result<()> {
        cleartext_login_gate(self.ver, self.allow_cleartext)
    }

    /// Delete the saved login token of this host, also on an unverified run:
    /// removing it sends nothing anywhere.
    pub fn forget_token(&self) {
        delete_cached_token(&self.host, self.ver, false);
    }

    /// The operator passed `--allow-cleartext-auth` and accepts a v1 login.
    pub fn allow_cleartext_auth(&mut self) {
        self.allow_cleartext = true;
    }

    /// Verification is off for this run. Do not read or write the token cache.
    pub fn skip_token_cache(&mut self) {
        self.skip_token_cache = true;
    }

    /// A fresh request against the same host, carrying the headers already set.
    ///
    /// `to_post` used to build a bare request and drop the User-Agent that
    /// `new` had set. Login and the v1 upload post through the client
    /// directly; this is the path every constructor that starts from an
    /// existing request uses, so the header cannot be forgotten again.
    fn derive(&self, method: Method, url: Url) -> Self {
        let mut inner = reqwest::Request::new(method, url);
        if let Some(ua) = self.inner.headers().get(USER_AGENT) {
            inner.headers_mut().insert(USER_AGENT, ua.clone());
        }
        Self {
            host: self.host.clone(),
            ver: self.ver,
            creds: self.creds.clone(),
            allow_cleartext: self.allow_cleartext,
            skip_token_cache: self.skip_token_cache,
            bearer: Arc::clone(&self.bearer),
            login_with: self.login_with.clone(),
            once: false,
            inner,
            multipart: None,
        }
    }

    /// A fresh GET against the same host and credentials.
    ///
    /// `send` consumes the request, so a command that needs more than one
    /// round-trip -- the version gate, then the call it was gating -- builds
    /// each from here rather than reusing one.
    pub fn to_get(&self) -> Result<Self> {
        let url = url_from_host(&self.host, self.ver.scheme())?;
        Ok(self.derive(Method::GET, url))
    }

    pub fn to_post(&self) -> Result<Self> {
        let url = url_from_host(&self.host, self.ver.scheme())?;
        Ok(self.derive(Method::POST, url))
    }

    /// A request against one of the fork's own paths, with an optional JSON
    /// body.
    ///
    /// Everything else here speaks the legacy API: one path, `/api/bmc`, with
    /// the operation in the query string. The certificate endpoints cannot,
    /// and that is deliberate on the daemon's side -- it writes every
    /// mutating legacy query to the audit log in full, so a private key in
    /// one would be recorded in clear.
    ///
    /// `path` is relative to `/api/bmc`, without a leading slash.
    pub fn to_path(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Self> {
        let mut url = url_from_host(&self.host, self.ver.scheme())?;
        url.set_path(&format!("api/bmc/{path}"));

        let mut built = self.derive(method, url);
        if let Some(body) = body {
            built.inner.headers_mut().insert(
                reqwest::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            // Serialised into bytes rather than streamed, because `send`
            // clones the request to retry it once without a token, and a
            // streaming body cannot be cloned.
            *built.inner.body_mut() = Some(serde_json::to_vec(body)?.into());
        }

        Ok(built)
    }

    pub fn set_multipart(&mut self, form: Form) {
        self.multipart = Some(form);
    }

    pub async fn send(mut self, client: Client) -> Result<Response> {
        let mut authenticated = cfg!(not(feature = "localhost")) || self.login_with.is_some();
        let mut local_token = local_token_for(
            cfg!(feature = "localhost") && !authenticated,
            &self.host,
            self.creds.0.is_some() || self.creds.1.is_some(),
            || read_cached_token(&self.host, self.ver, self.skip_token_cache).is_some(),
            || read_local_token(Path::new(LOCAL_TOKEN_PATH)),
        );
        let as_post = sent_as_post(self.inner.method(), self.inner.url());
        let mut fell_back_to_get = false;

        let mut retried_unauthorized = false;

        let resp = loop {
            // `take` below spends the upload. A retry after that posts an empty body.
            let body_spent = self.multipart.is_some();
            let mut inner = self.inner.try_clone().unwrap();
            if as_post && !fell_back_to_get {
                *inner.method_mut() = Method::POST;
            }
            let mut builder = RequestBuilder::from_parts(client.clone(), inner);

            if authenticated {
                let token = self.get_bearer_token(&client).await?;
                builder = builder.bearer_auth(token);
            } else if let Some(token) = self.session_bearer() {
                // The localhost build starts unauthenticated. A bearer this
                // process already obtained is sent as-is, so a progress poll
                // does not log in again.
                builder = builder.bearer_auth(token);
            } else if let Some(token) = &local_token {
                builder = builder.bearer_auth(token);
            }

            if let Some(form) = self.multipart.take() {
                builder = builder.multipart(form);
            }

            let resp = builder.send().await?;
            if retry_as_get(resp.status(), as_post, fell_back_to_get) {
                fell_back_to_get = true;
            } else if resp.status() == StatusCode::UNAUTHORIZED
                && !self.once
                && retry_after_unauthorized(retried_unauthorized, body_spent)
            {
                delete_cached_token(&self.host, self.ver, self.skip_token_cache);
                // The bearer just sent was refused. Drop it so this retry
                // logs in again. The cache file is still left in place while
                // verification is off.
                self.clear_session_bearer();
                local_token = None;
                authenticated = true;
                retried_unauthorized = true;
            } else {
                break resp;
            }
        };

        Ok(resp)
    }

    async fn get_bearer_token(&self, client: &Client) -> Result<String> {
        // Verification is off: the bearer from this process is reused. It was
        // issued by this run, so it is not a token read from the cache.
        if let Some(token) = self.session_bearer() {
            return Ok(token);
        }

        // Credentials skip the cache. Otherwise try the file, then prompt.
        // A token is never read for plain HTTP: the cache is per https host,
        // and an http request must not present it. While verification is off
        // the cache is not read either. Nor with `login_as`: its password has
        // to be checked, and the saved token may be another account's.
        if self.login_with.is_none() && self.creds.0.is_none() && self.creds.1.is_none() {
            if let Some(token) = read_cached_token(&self.host, self.ver, self.skip_token_cache) {
                return Ok(token);
            }
        }

        let creds = match &self.login_with {
            Some((user, password)) => (Some(user.clone()), Some(password.clone())),
            None => self.creds.clone(),
        };
        let token = request_token(
            &self.host,
            self.ver,
            &creds,
            client,
            self.allow_cleartext,
            self.skip_token_cache,
        )
        .await?;
        self.remember_session_bearer(&token);
        Ok(token)
    }

    /// Whether a login is kept in memory for the next request of this run.
    fn keeps_bearer(&self) -> bool {
        self.skip_token_cache || self.login_with.is_some()
    }

    /// `None` on a verified run, which still uses the token cache, and until
    /// this process has logged in while verification is off or with
    /// [`Self::login_as`].
    fn session_bearer(&self) -> Option<String> {
        if !self.keeps_bearer() {
            return None;
        }
        self.bearer
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn remember_session_bearer(&self, token: &str) {
        if !self.keeps_bearer() {
            return;
        }
        *self.bearer.lock().unwrap_or_else(|err| err.into_inner()) = Some(token.to_owned());
    }

    fn clear_session_bearer(&self) {
        if !self.keeps_bearer() {
            return;
        }
        *self.bearer.lock().unwrap_or_else(|err| err.into_inner()) = None;
    }

    pub fn url(&self) -> &Url {
        self.inner.url()
    }

    pub fn url_mut(&mut self) -> &mut Url {
        self.inner.url_mut()
    }

    pub fn clone(&self) -> Self {
        let inner = self
            .inner
            .try_clone()
            .expect("request cannot be cloned: body is a stream");

        Self {
            host: self.host.clone(),
            ver: self.ver,
            creds: self.creds.clone(),
            allow_cleartext: self.allow_cleartext,
            skip_token_cache: self.skip_token_cache,
            bearer: Arc::clone(&self.bearer),
            login_with: self.login_with.clone(),
            once: self.once,
            inner,
            multipart: None,
        }
    }
}

impl Deref for Request {
    type Target = reqwest::Request;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for Request {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

fn url_from_host(host: &str, scheme: &str) -> Result<Url> {
    let mut url = Url::parse(&format!("{}://{}", scheme, host))?;
    url.set_path("api/bmc");
    Ok(url)
}

/// `scheme://host:port`, default port included, IPv6 bracketed.
fn token_endpoint(host: &str, ver: ApiVersion) -> String {
    endpoint_key(host, ver.scheme())
}

/// The token bmcd writes at startup for clients on the board itself. It is
/// accepted only from a loopback peer, so it is never sent anywhere else.
const LOCAL_TOKEN_PATH: &str = "/run/bmcd/local-token";

/// The local token goes on the first attempt only from the localhost build,
/// to a loopback host, when no credentials were given and no token is cached.
/// The cache and the token file are not read otherwise.
fn local_token_for(
    localhost_build: bool,
    host: &str,
    has_creds: bool,
    has_cached_token: impl FnOnce() -> bool,
    read: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if !localhost_build
        || has_creds
        || !crate::tls_verify::is_loopback_host(host)
        || has_cached_token()
    {
        return None;
    }
    read()
}

/// Absent, unreadable or empty is `None`, and the normal login follows.
fn read_local_token(path: &Path) -> Option<String> {
    let token = std::fs::read_to_string(path).ok()?;
    let token = token.trim();
    (!token.is_empty()).then(|| token.to_owned())
}

/// A legacy `opt=set` changes state, so it goes as POST with its query string
/// unchanged. Requests that are already POST (the upload) and reads stay as
/// they are.
fn sent_as_post(method: &Method, url: &Url) -> bool {
    *method == Method::GET
        && url.path() == "/api/bmc"
        && url.query_pairs().any(|(k, v)| k == "opt" && v == "set")
}

/// An older bmcd routes `opt=set` on GET only and answers a POST with 405,
/// having executed nothing. The identical request goes once more as GET.
fn retry_as_get(status: StatusCode, sent_as_post: bool, already_fell_back: bool) -> bool {
    status == StatusCode::METHOD_NOT_ALLOWED && sent_as_post && !already_fell_back
}

/// A 401 is sent again once. It is not sent again when this attempt already
/// posted the upload body, because that body cannot be built a second time.
fn retry_after_unauthorized(already_retried: bool, body_spent: bool) -> bool {
    !already_retried && !body_spent
}

/// Printed once, from `main`, on every `--insecure` / `TPI_INSECURE` run.
pub(crate) const INSECURE_WARNING: &str = "warning: --insecure skips certificate verification, so this run does not reuse or store a login token";

/// `skip` is set while certificate verification is off. The saved token must
/// not be sent to a host we have not authenticated, and a token learned from
/// that host must not be stored for a later verified run.
fn read_cached_token(host: &str, ver: ApiVersion, skip: bool) -> Option<String> {
    if skip || ver == ApiVersion::V1 {
        return None;
    }
    let path = token_file(host, ver)?;
    read_token_file(&path, false)
}

fn read_token_file(path: &Path, skip: bool) -> Option<String> {
    if skip {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn delete_cached_token(host: &str, ver: ApiVersion, skip: bool) {
    if let Some(path) = token_file(host, ver) {
        remove_token_file(&path, skip);
    }
}

fn remove_token_file(path: &Path, skip: bool) {
    if skip {
        return;
    }
    let _ = fs::remove_file(path);
}

/// None when there is no cache directory. The token is not written to `.`.
fn token_file(host: &str, ver: ApiVersion) -> Option<PathBuf> {
    dirs::cache_dir().map(|root| token_file_at(&root, &token_endpoint(host, ver)))
}

fn token_file_at(root: &Path, key: &str) -> PathBuf {
    crate::cache::cache_path(root, "tokens", key)
}

async fn request_token(
    host: &str,
    ver: ApiVersion,
    creds: &(Option<String>, Option<String>),
    client: &Client,
    allow_cleartext: bool,
    skip_token_cache: bool,
) -> Result<String> {
    // Before the prompt and before the POST. A refusal that still asked for
    // the password, or still sent it, would miss the point.
    cleartext_login_gate(ver, allow_cleartext)?;
    warn_cleartext_login(ver, allow_cleartext);

    let mut auth_url = url_from_host(host, ver.scheme())?;

    auth_url
        .path_segments_mut()
        .expect("URL cannot be a base")
        .push("authenticate");

    // Save token to a file only if credentials weren't supplied from the command line.
    // Never while verification is off: that token would be reused on a later,
    // verified, run.
    let save_token = !skip_token_cache && creds.0.is_none() && creds.1.is_none();

    let (username, password) = match creds.clone() {
        (Some(username), Some(password)) => (username, password),
        (Some(username), None) => {
            let password = prompt::password("Password")?;
            (username, password)
        }
        (None, Some(password)) => {
            let username = prompt::simple("User")?;
            (username, password)
        }
        (None, None) => {
            let username = prompt::simple("User")?;
            let password = prompt::password("Password")?;
            (username, password)
        }
    };

    let body = serde_json::json!({
        "username": username,
        "password": password
    });

    let resp = client.post(auth_url).json(&body).send().await?;

    match resp.status() {
        StatusCode::OK => {
            let json = resp.json::<serde_json::Value>().await?;
            let token = get_param(&json, "id")?;

            if save_token {
                if let Err(e) = cache_token(host, ver, &token, skip_token_cache) {
                    // stderr, so `tpi --json` stays a single JSON value.
                    // A skipped cache is not a failure and does not warn.
                    if !skip_token_cache {
                        eprintln!("Warning: the token was not cached: {e:#}");
                    }
                }
            }

            Ok(token)
        }
        // A refused login used to be 403. A newer bmcd answers 401, and a
        // body it cannot read is 400. All three carry the reason as text.
        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => bail!(
            "{}",
            resp.text()
                .await
                .unwrap_or("could not authenticate".to_string())
        ),
        StatusCode::TOO_MANY_REQUESTS => bail!(
            "too many failed logins; try again {}",
            retry_after(resp.headers())
        ),
        x => bail!("Unexpected status code {x}"),
    }
}

/// When a 429 allows the next try, from its `Retry-After` in seconds.
pub(crate) fn retry_after(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or_else(
            || "later".to_string(),
            |seconds| format!("in {seconds} seconds"),
        )
}

/// `-a v1` posts `{username, password}` to `http`. Refuse unless the
/// operator set `--allow-cleartext-auth`. v1.1 is HTTPS and is not asked.
fn cleartext_login_gate(ver: ApiVersion, allow: bool) -> Result<()> {
    if ver != ApiVersion::V1 || allow {
        return Ok(());
    }
    bail!(
        "-a v1 would send the username and password over plain HTTP. \
         Pass --allow-cleartext-auth to do that anyway."
    )
}

/// Once per process, and only after the operator opted in. A retry of the
/// same login must not print it again.
fn warn_cleartext_login(ver: ApiVersion, allow: bool) {
    if ver != ApiVersion::V1 || !allow {
        return;
    }
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    eprintln!("warning: -a v1 sends the username and password over plain HTTP");
}

fn get_param(results: &serde_json::Value, key: &str) -> Result<String> {
    Ok(results
        .get(key)
        .with_context(|| format!("API error: Expected `{key}` attribute"))?
        .as_str()
        .with_context(|| format!("API error: `{key}` value is not a string"))?
        .to_owned())
}

fn cache_token(host: &str, ver: ApiVersion, token: &str, skip: bool) -> Result<()> {
    store_cached_token(
        dirs::cache_dir().as_deref(),
        ver,
        &token_endpoint(host, ver),
        token,
        skip,
    )
}

/// `Ok` and no file when `skip` is set. Callers must not treat that as a
/// failure: the token was deliberately not written.
fn store_cached_token(
    root: Option<&Path>,
    ver: ApiVersion,
    key: &str,
    token: &str,
    skip: bool,
) -> Result<()> {
    if skip {
        return Ok(());
    }
    cache_token_in(root, ver, key, token)
}

fn cache_token_in(root: Option<&Path>, ver: ApiVersion, key: &str, token: &str) -> Result<()> {
    if ver == ApiVersion::V1 {
        return Ok(());
    }
    let Some(root) = root else {
        anyhow::bail!("no cache directory, so the token was not written");
    };
    cache_token_at(root, key, token)
}

/// The single token file of earlier versions, sent to whatever --host was in
/// use. Removed once a per-host token has been written in its place.
const LEGACY_TOKEN_FILE: &str = "tpi_token";

fn cache_token_at(root: &Path, key: &str, token: &str) -> Result<()> {
    let path = token_file_at(root, key);
    // The cache directory itself is the system's, and may not exist yet.
    fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    let tpi = root.join("tpi");
    private_dir(&tpi)?;
    private_dir(&tpi.join("tokens"))?;
    write_private(&path, token.as_bytes())?;
    let _ = fs::remove_file(root.join(LEGACY_TOKEN_FILE));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::USER_AGENT;
    use reqwest::Method;
    use std::io::{BufRead, BufReader, Read, Write};

    #[test]
    fn v1_refuses_a_login_unless_the_operator_opts_in() {
        let err = cleartext_login_gate(ApiVersion::V1, false).unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("--allow-cleartext-auth"),
            "the error has to name the flag: {text}"
        );
        assert!(
            text.contains("plain HTTP"),
            "the error has to say why: {text}"
        );
        assert!(cleartext_login_gate(ApiVersion::V1, true).is_ok());
        assert!(cleartext_login_gate(ApiVersion::V1_1, false).is_ok());
        assert!(cleartext_login_gate(ApiVersion::V1_1, true).is_ok());
    }

    #[test]
    fn every_constructor_copies_the_user_agent() {
        let req = Request::new(
            "board.local".into(),
            ApiVersion::V1_1,
            (None, None),
            "TPI (test)",
        )
        .unwrap();
        let ua = |request: &Request| {
            request
                .headers()
                .get(USER_AGENT)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(ua(&req), "TPI (test)");
        assert_eq!(ua(&req.to_get().unwrap()), "TPI (test)");
        assert_eq!(ua(&req.to_post().unwrap()), "TPI (test)");
        assert_eq!(
            ua(&req.to_path(Method::POST, "about", None).unwrap()),
            "TPI (test)"
        );
    }

    /// Every request built from another one keeps what was decided for the run.
    /// Without `skip_token_cache`, `--insecure` would send the saved token to a
    /// host nobody verified.
    ///
    /// The cache directory comes from the environment, so the body runs in a
    /// child of this test binary with a directory of its own.
    #[test]
    fn a_request_built_from_an_insecure_one_never_uses_the_saved_token() {
        const CHILD: &str = "TPI_TEST_DERIVED_TOKEN";
        if std::env::var_os(CHILD).is_none() {
            let root = std::env::temp_dir().join(format!("tpi-derived-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir(&root).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("request::tests::a_request_built_from_an_insecure_one_never_uses_the_saved_token")
                .env(CHILD, "1")
                .env("HOME", &root)
                .env("XDG_CACHE_HOME", &root)
                .output()
                .unwrap();
            let _ = fs::remove_dir_all(&root);
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && text.contains("1 passed"),
                "{text}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let _ = rustls::crypto::ring::default_provider().install_default();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let client = Client::new();
        let host = "board.local";
        let new = || Request::new(host.into(), ApiVersion::V1_1, (None, None), "test").unwrap();
        let derived = |request: &Request| {
            [
                request.to_get().unwrap(),
                request.to_post().unwrap(),
                request.to_path(Method::POST, "about", None).unwrap(),
                request.clone(),
                request.to_get().unwrap().to_post().unwrap(),
            ]
        };
        cache_token(host, ApiVersion::V1_1, "saved", false).unwrap();

        // The control: a verified run does use the saved token.
        for request in derived(&new()) {
            let token = runtime.block_on(request.get_bearer_token(&client));
            assert_eq!(token.unwrap(), "saved");
        }

        let mut insecure = new();
        insecure.skip_token_cache();
        insecure.allow_cleartext_auth();
        for request in derived(&insecure) {
            assert!(request.skip_token_cache);
            assert!(request.allow_cleartext);
            assert!(Arc::ptr_eq(&request.bearer, &insecure.bearer));
            assert!(read_cached_token(host, request.ver, request.skip_token_cache).is_none());
        }
        // The bearer of this run is shared, and is the one that is sent.
        insecure.to_get().unwrap().remember_session_bearer("fresh");
        for request in derived(&insecure) {
            let token = runtime.block_on(request.get_bearer_token(&client));
            assert_eq!(token.unwrap(), "fresh");
        }
        let file = token_file(host, ApiVersion::V1_1).unwrap();
        assert_eq!(fs::read_to_string(file).unwrap(), "saved");

        // `login_as` logs in and never takes the saved token. Nothing listens
        // on port 1, so the login fails instead of answering "saved".
        let host = "127.0.0.1:1";
        cache_token(host, ApiVersion::V1_1, "saved", false).unwrap();
        let mut request =
            Request::new(host.into(), ApiVersion::V1_1, (None, None), "test").unwrap();
        let token = runtime.block_on(request.get_bearer_token(&client));
        assert_eq!(token.unwrap(), "saved");
        request.login_as("root", "password");
        let error = runtime
            .block_on(request.get_bearer_token(&client))
            .unwrap_err();
        assert!(format!("{error:#}").contains("/authenticate"), "{error:#}");
    }

    #[test]
    fn an_unverified_run_does_not_read_or_write_or_delete_the_token() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("tpi-insecure-{}-{n}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let key = token_endpoint("board.local", ApiVersion::V1_1);
        let path = token_file_at(&root, &key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "secret").unwrap();

        assert!(read_token_file(&path, true).is_none());
        assert_eq!(read_token_file(&path, false).as_deref(), Some("secret"));

        store_cached_token(Some(&root), ApiVersion::V1_1, &key, "new-secret", true).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "secret");

        remove_token_file(&path, true);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "secret");
        remove_token_file(&path, false);
        assert!(!path.exists());

        assert!(INSECURE_WARNING.contains("--insecure"));
        assert!(INSECURE_WARNING.contains("token"));
        let _ = std::fs::remove_dir_all(&root);
    }
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn a_token_is_keyed_by_scheme_host_and_port() {
        assert_eq!(
            token_endpoint("board.local", ApiVersion::V1_1),
            "https://board.local:443"
        );
        assert_ne!(
            token_endpoint("board.local", ApiVersion::V1_1),
            token_endpoint("other.local", ApiVersion::V1_1)
        );
        assert_ne!(
            token_endpoint("board.local", ApiVersion::V1_1),
            token_endpoint("board.local:8443", ApiVersion::V1_1)
        );
    }

    #[test]
    fn a_cached_token_is_mode_0600_in_a_directory_mode_0700() {
        let root = crate::cache::scratch("token");
        let key = token_endpoint("board.local", ApiVersion::V1_1);
        cache_token_at(&root, &key, "secret").unwrap();
        let path = token_file_at(&root, &key);
        assert_eq!(fs::read_to_string(&path).unwrap(), "secret");
        let other = token_file_at(&root, &token_endpoint("other.local", ApiVersion::V1_1));
        assert!(!other.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&root.join("tpi")), 0o700);
            assert_eq!(mode(&root.join("tpi").join("tokens")), 0o700);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_first_per_host_token_removes_the_old_single_file() {
        let root = std::env::temp_dir().join(format!("tpi-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // The cache directory need not exist yet; then there is nothing to remove.
        let key = token_endpoint("board.local", ApiVersion::V1_1);
        cache_token_at(&root, &key, "first").unwrap();
        fs::write(root.join(LEGACY_TOKEN_FILE), "old").unwrap();
        cache_token_at(&root, &key, "secret").unwrap();
        assert!(!root.join(LEGACY_TOKEN_FILE).exists());
        assert_eq!(
            fs::read_to_string(token_file_at(&root, &key)).unwrap(),
            "secret"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_the_token_path_is_replaced_and_not_written_through() {
        let root = crate::cache::scratch("token-link");
        let key = token_endpoint("board.local", ApiVersion::V1_1);
        cache_token_at(&root, &key, "first").unwrap();
        let path = token_file_at(&root, &key);
        fs::remove_file(&path).unwrap();
        let victim = root.join("victim");
        fs::write(&victim, "untouched").unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        cache_token_at(&root, &key, "secret").unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(!fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_to_string(&path).unwrap(), "secret");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn http_never_reads_or_writes_a_token_and_no_cache_dir_means_no_file() {
        assert!(read_cached_token("board.local", ApiVersion::V1, false).is_none());
        assert!(cache_token_in(None, ApiVersion::V1, "http://board.local:80", "secret").is_ok());
        let error = cache_token_in(None, ApiVersion::V1_1, "https://board.local:443", "secret")
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("no cache directory"),
            "{error:#}"
        );
        assert!(!PathBuf::from("tpi_token").exists());
    }

    #[test]
    fn a_401_is_retried_once() {
        assert!(retry_after_unauthorized(false, false));
        assert!(!retry_after_unauthorized(true, false));
    }

    #[test]
    fn a_401_is_not_retried_after_the_body_was_sent() {
        assert!(!retry_after_unauthorized(false, true));
        assert!(!retry_after_unauthorized(true, true));
    }

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    #[test]
    fn a_set_goes_as_post_and_a_get_or_an_upload_does_not_change() {
        let set = url("https://board.local/api/bmc?opt=set&type=power&node1=1");
        let get = url("https://board.local/api/bmc?opt=get&type=power");
        let path = url("https://board.local/api/bmc/network/switch");
        assert!(sent_as_post(&Method::GET, &set));
        assert!(!sent_as_post(&Method::GET, &get));
        assert!(!sent_as_post(&Method::GET, &path));
        // The upload is POST already and stays so.
        assert!(!sent_as_post(&Method::POST, &set));
    }

    #[test]
    fn a_405_to_a_post_is_retried_once_as_get() {
        assert!(retry_as_get(StatusCode::METHOD_NOT_ALLOWED, true, false));
        assert!(!retry_as_get(StatusCode::METHOD_NOT_ALLOWED, true, true));
        assert!(!retry_as_get(StatusCode::METHOD_NOT_ALLOWED, false, false));
        assert!(!retry_as_get(StatusCode::OK, true, false));
    }

    #[test]
    fn the_local_token_is_read_only_for_a_loopback_host_without_other_credentials() {
        let token = || Some("local".to_owned());
        assert_eq!(
            local_token_for(true, "127.0.0.1", false, || false, token),
            Some("local".into())
        );
        assert_eq!(
            local_token_for(true, "[::1]:443", false, || false, token),
            Some("local".into())
        );
        let never = || -> Option<String> { panic!("read for a host it must not go to") };
        assert_eq!(
            local_token_for(true, "turingpi.local", false, || false, never),
            None
        );
        // One definition of loopback, shared with the certificate check: an
        // IP literal. A name can be pointed anywhere.
        assert_eq!(
            local_token_for(true, "localhost", false, || false, never),
            None
        );
        assert_eq!(
            local_token_for(false, "127.0.0.1", false, || false, never),
            None
        );
        assert_eq!(
            local_token_for(true, "127.0.0.1", true, || false, never),
            None
        );
        assert_eq!(
            local_token_for(true, "127.0.0.1", false, || true, never),
            None
        );
    }

    #[test]
    fn a_missing_or_empty_local_token_file_means_the_normal_login() {
        let dir = crate::cache::scratch("local-token");
        let path = dir.join("local-token");
        assert_eq!(read_local_token(&path), None);
        std::fs::write(&path, "\n").unwrap();
        assert_eq!(read_local_token(&path), None);
        std::fs::write(&path, "abcDEF123\n").unwrap();
        assert_eq!(read_local_token(&path), Some("abcDEF123".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An older bmcd: `opt=set` on POST is 405, on GET it runs. Every
    /// request line is recorded; each response closes its connection.
    fn old_board() -> (String, Arc<Mutex<Vec<String>>>) {
        // `Client::new` needs a rustls provider. The command installs one;
        // these tests build the client themselves.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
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
                let (status, body) = if line.contains("/authenticate") {
                    ("200 OK", r#"{"id":"token"}"#)
                } else if line.starts_with("POST ") {
                    ("405 Method Not Allowed", "use GET")
                } else {
                    ("200 OK", r#"{"response":[{"result":"ok"}]}"#)
                };
                log.lock().unwrap().push(line);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (host, seen)
    }

    #[tokio::test]
    async fn an_older_board_gets_the_set_again_as_get_after_405() {
        let (host, seen) = old_board();
        let creds = (Some("root".to_owned()), Some("secret".to_owned()));
        let mut request = Request::new(host, ApiVersion::V1, creds, "test").unwrap();
        request.allow_cleartext_auth();
        request
            .url_mut()
            .query_pairs_mut()
            .append_pair("opt", "set")
            .append_pair("type", "power")
            .append_pair("node1", "1");
        let response = request.send(Client::new()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let calls: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|line| !line.contains("/authenticate"))
            .cloned()
            .collect();
        assert_eq!(
            calls,
            [
                "POST /api/bmc?opt=set&type=power&node1=1 HTTP/1.1",
                "GET /api/bmc?opt=set&type=power&node1=1 HTTP/1.1",
            ]
        );
    }

    #[tokio::test]
    async fn a_get_stays_a_get() {
        let (host, seen) = old_board();
        let creds = (Some("root".to_owned()), Some("secret".to_owned()));
        let mut request = Request::new(host, ApiVersion::V1, creds, "test").unwrap();
        request.allow_cleartext_auth();
        request
            .url_mut()
            .query_pairs_mut()
            .append_pair("opt", "get")
            .append_pair("type", "power");
        let response = request.send(Client::new()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let calls: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|line| !line.contains("/authenticate"))
            .cloned()
            .collect();
        assert_eq!(calls, ["GET /api/bmc?opt=get&type=power HTTP/1.1"]);
    }

    #[test]
    fn a_missing_or_mistyped_parameter_is_an_error() {
        let missing = get_param(&serde_json::json!({}), "id").unwrap_err();
        assert!(missing.to_string().contains("id"), "{missing}");
        let wrong = get_param(&serde_json::json!({"id": 1}), "id").unwrap_err();
        assert!(wrong.to_string().contains("not a string"), "{wrong}");
        assert_eq!(
            get_param(&serde_json::json!({"id": "token"}), "id").unwrap(),
            "token"
        );
    }

    /// Like `old_board`, except a request with no bearer is 401. The
    /// localhost build sends that first request unauthenticated, and the
    /// 401 is what makes it attempt a login.
    fn board_that_requires_a_token() -> (String, Arc<Mutex<Vec<String>>>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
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
                let mut authorized = false;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap();
                        } else if name.eq_ignore_ascii_case("authorization")
                            && !value.trim().is_empty()
                        {
                            authorized = true;
                        }
                    }
                }
                let mut body = vec![0u8; length];
                reader.read_exact(&mut body).unwrap();
                let line = line.trim().to_owned();
                let (status, body) = if line.contains("/authenticate") {
                    ("200 OK", r#"{"id":"token"}"#)
                } else if !authorized {
                    ("401 Unauthorized", "login required")
                } else {
                    ("200 OK", r#"{"response":[{"result":"ok"}]}"#)
                };
                log.lock().unwrap().push(line);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (host, seen)
    }

    #[tokio::test]
    async fn a_refused_v1_login_does_not_request_authenticate() {
        let (host, seen) = board_that_requires_a_token();
        let creds = (Some("root".to_owned()), Some("secret".to_owned()));
        // No proxy: a developer HTTP_PROXY would hide whether this process
        // posted to the board standing in for the BMC.
        let client = Client::builder().no_proxy().build().unwrap();
        let request = Request::new(host.clone(), ApiVersion::V1, creds.clone(), "test").unwrap();
        let err = request.send(client.clone()).await.unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("--allow-cleartext-auth"),
            "the refusal has to name the flag: {text}"
        );
        assert!(
            text.contains("plain HTTP"),
            "the refusal has to say why: {text}"
        );
        assert!(
            !text.contains("error sending request"),
            "the send path must return before client.post: {text}"
        );
        let refused = seen.lock().unwrap().clone();
        assert!(
            refused.iter().all(|line| !line.contains("/authenticate")),
            "a refused v1 login must not request /authenticate, saw {refused:?}"
        );

        // Same server, flag set: it does record /authenticate, so the empty
        // log above is the refusal and not a fixture that never accepts.
        let mut allowed = Request::new(host, ApiVersion::V1, creds, "test").unwrap();
        allowed.allow_cleartext_auth();
        allowed.send(client).await.unwrap();
        let allowed_calls = seen.lock().unwrap().clone();
        assert!(
            allowed_calls
                .iter()
                .any(|line| line.contains("/authenticate")),
            "an opted-in login does request /authenticate, saw {allowed_calls:?}"
        );
    }

    /// Records each request line and, when present, the Authorization value.
    fn board_issuing(token: &str) -> (String, Arc<Mutex<Vec<String>>>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let issued = token.to_owned();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut length = 0usize;
                let mut authorization = None;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap();
                        } else if name.eq_ignore_ascii_case("authorization") {
                            authorization = Some(value.trim().to_owned());
                        }
                    }
                }
                let mut body = vec![0u8; length];
                reader.read_exact(&mut body).unwrap();
                let line = line.trim().to_owned();
                // The localhost build sends the first request with no bearer.
                // A 401 is what makes that build log in, so two sends can
                // show that the issued bearer is reused.
                let (status, body) = if line.contains("/authenticate") {
                    ("200 OK", format!(r#"{{"id":"{issued}"}}"#))
                } else if authorization.is_none() {
                    ("401 Unauthorized", "login required".to_owned())
                } else {
                    ("200 OK", r#"{"response":[{"result":"ok"}]}"#.to_owned())
                };
                let mut recorded = log.lock().unwrap();
                recorded.push(line);
                if let Some(authorization) = authorization {
                    recorded.push(format!("authorization: {authorization}"));
                }
                drop(recorded);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (host, seen)
    }

    #[tokio::test]
    async fn two_insecure_sends_authenticate_once() {
        let (host, seen) = board_issuing("fresh");
        let creds = (Some("root".to_owned()), Some("secret".to_owned()));
        let mut request = Request::new(host, ApiVersion::V1, creds, "test").unwrap();
        request.allow_cleartext_auth();
        request.skip_token_cache();
        request
            .url_mut()
            .query_pairs_mut()
            .append_pair("opt", "get")
            .append_pair("type", "info");

        // Flash progress clones the handler's request and sends that. A
        // second call built with `to_get` is the other way a run sends twice.
        let first = request.clone().send(Client::new()).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let second = request.to_get().unwrap().send(Client::new()).await.unwrap();
        assert_eq!(second.status(), StatusCode::OK);

        let lines = seen.lock().unwrap().clone();
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("/authenticate"))
                .count(),
            1,
            "{lines:?}"
        );
        let bearers: Vec<_> = lines
            .iter()
            .filter(|line| line.starts_with("authorization:"))
            .cloned()
            .collect();
        // The value just issued, not a token that was already on disk.
        assert_eq!(
            bearers,
            [
                "authorization: Bearer fresh".to_string(),
                "authorization: Bearer fresh".to_string(),
            ]
        );
    }

    /// Answers `POST /api/bmc/authenticate` with `status` and `reason`.
    /// Other paths are not used: the login is the request under test.
    fn board_that_refuses_login(status: &'static str, reason: &'static str) -> String {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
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
                let (code, body) = if line.contains("/authenticate") {
                    (status, reason)
                } else {
                    ("200 OK", r#"{"response":[{"result":"ok"}]}"#)
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {code}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        host
    }

    async fn login_error(status: &'static str, reason: &'static str) -> String {
        let host = board_that_refuses_login(status, reason);
        let creds = (Some("root".to_owned()), Some("secret".to_owned()));
        let client = Client::builder().no_proxy().build().unwrap();
        request_token(&host, ApiVersion::V1, &creds, &client, true, true)
            .await
            .unwrap_err()
            .to_string()
    }

    #[tokio::test]
    async fn a_login_403_prints_the_board_reason() {
        let text = login_error("403 Forbidden", "Invalid username or password").await;
        assert_eq!(text, "Invalid username or password");
    }

    #[tokio::test]
    async fn a_login_401_prints_the_board_reason() {
        let text = login_error("401 Unauthorized", "Invalid username or password").await;
        assert_eq!(text, "Invalid username or password");
    }

    #[tokio::test]
    async fn a_login_400_prints_the_board_reason() {
        let text = login_error("400 Bad Request", "username and password are required").await;
        assert_eq!(text, "username and password are required");
    }
}
