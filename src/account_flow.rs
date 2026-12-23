//! Account flows of [`HongguoControlPlugin`]: web QR login, logout, loading the stored
//! credential, and syncing favorites / watch history with the logged-in account.
//!
//! The credential lives only in the host secret store and in memory; plugin state keeps the
//! profile (uid and nickname). Nothing here logs cookies or tokens.

use super::*;

const MAX_LOGIN_BODY_BYTES: usize = 256 * 1024;
const LOGIN_FAILED_MESSAGE: &str = "登录没有完成，请刷新二维码重试";
const CREDENTIAL_SAVE_FAILED_MESSAGE: &str = "登录凭据没能保存，请重试";
const SYNC_FAILED_MESSAGE: &str = "同步没有完成，请稍后重试";

impl HongguoControlPlugin {
    // -----------------------------------------------------------------------
    // QR login
    // -----------------------------------------------------------------------

    /// Starts a fresh QR login attempt and shows the login modal.
    pub(super) fn begin_login<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        let return_to = match self.modal {
            ModalKind::Login => self.login.as_ref().map_or(ModalKind::None, |l| l.return_to),
            other => other,
        };
        self.close_jobs(host, |job| job.kind.is_login());
        self.login_seq = self.login_seq.wrapping_add(1);
        let attempt = self.login_seq;
        let started_ms = self.now_ms(host);
        self.login = Some(LoginAttempt {
            attempt,
            token: String::new(),
            jar: CookieJar::default(),
            tt_token: None,
            started_ms,
            hops: 0,
            return_to,
        });
        self.view.login = Some(LoginView::default());
        self.modal = ModalKind::Login;
        if let Err(code) = self.start_http(
            host,
            build_get_qrcode_request(),
            HttpJobKind::LoginQr { attempt },
            MAX_LOGIN_BODY_BYTES,
            false,
            None,
        ) {
            log_warn(
                cmds,
                format!("hongguo login: get_qrcode not submitted ({code:?})"),
            );
            self.set_login_stage(LoginStage::Failed, Some("无法连接红果登录服务，请稍后重试"));
        }
        self.push_ui_refresh(cmds);
    }

    /// Login modal timer tick: polls the scan state while the QR code is live.
    pub(super) fn poll_login<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        let polling = self
            .view
            .login
            .as_ref()
            .is_some_and(|v| matches!(v.stage, LoginStage::Waiting | LoginStage::Scanned));
        let Some(login) = self.login.as_ref().filter(|_| polling) else {
            return;
        };
        if self.now_ms(host).saturating_sub(login.started_ms) >= QR_ATTEMPT_TTL_MS {
            self.close_jobs(host, |job| job.kind.is_login());
            self.set_login_stage(LoginStage::Expired, None);
            self.push_ui_refresh(cmds);
            return;
        }
        if self.in_flight_http.values().any(|job| job.kind.is_login()) {
            return;
        }
        let attempt = login.attempt;
        match build_check_qrconnect_request(&login.token, &login.jar) {
            Ok(spec) => {
                if let Err(code) = self.start_http(
                    host,
                    spec,
                    HttpJobKind::LoginPoll { attempt },
                    MAX_LOGIN_BODY_BYTES,
                    false,
                    None,
                ) {
                    // The next timer tick tries again.
                    log_warn(
                        cmds,
                        format!("hongguo login: poll not submitted ({code:?})"),
                    );
                }
            }
            Err(err) => {
                log_warn(cmds, format!("hongguo login: {err}"));
                self.set_login_stage(LoginStage::Failed, Some(LOGIN_FAILED_MESSAGE));
                self.push_ui_refresh(cmds);
            }
        }
    }

    /// Drops the login attempt (its requests too) and returns the modal it was opened from.
    pub(super) fn cancel_login<H: Host>(&mut self, host: &mut H) -> ModalKind {
        self.close_jobs(host, |job| job.kind.is_login());
        self.view.login = None;
        self.login.take().map_or(ModalKind::None, |l| l.return_to)
    }

    /// Shows the modal the login was opened from, or closes the login modal.
    pub(super) fn return_from_login<H: Host>(
        &mut self,
        host: &mut H,
        return_to: ModalKind,
        cmds: &mut Vec<HostCommand>,
    ) {
        match return_to {
            ModalKind::Settings => self.open_settings(host, cmds),
            ModalKind::None | ModalKind::Login => {
                self.modal = ModalKind::None;
                cmds.push(HostCommand::CloseModal {
                    id: Some(MODAL_LOGIN_ID.to_string()),
                });
            }
        }
    }

    pub(super) fn on_login_http<H: Host>(
        &mut self,
        host: &mut H,
        kind: HttpJobKind,
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let attempt = match &kind {
            HttpJobKind::LoginQr { attempt }
            | HttpJobKind::LoginPoll { attempt }
            | HttpJobKind::LoginHop { attempt, .. }
            | HttpJobKind::AccountInfo { attempt } => *attempt,
            _ => return,
        };
        if !self.login.as_ref().is_some_and(|l| l.attempt == attempt) {
            return;
        }
        if let Ok(done) = &outcome
            && let Some(login) = self.login.as_mut()
        {
            login.jar.absorb_response_headers(&done.headers);
            if let Some(token) = response_tt_token(&done.headers) {
                login.tt_token = Some(token);
            }
        }
        match kind {
            HttpJobKind::LoginQr { .. } => self.on_qr_ticket(host, outcome, cmds),
            HttpJobKind::LoginPoll { .. } => self.on_login_poll(host, outcome, cmds),
            HttpJobKind::LoginHop { url, .. } => self.on_login_hop(host, &url, outcome, cmds),
            HttpJobKind::AccountInfo { .. } => self.on_account_info(host, outcome, cmds),
            _ => {}
        }
        self.push_ui_refresh(cmds);
    }

    fn on_qr_ticket<H: Host>(
        &mut self,
        host: &mut H,
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let ticket = outcome
            .and_then(|done| parse_get_qrcode_response(&done.body))
            .and_then(|t| png_to_qr_rows(&t.png).map(|rows| (t.token, rows)));
        match ticket {
            Ok((token, rows)) => {
                let now = self.now_ms(host);
                self.apply_qr_ticket(token, rows, now);
            }
            Err(err) => {
                log_warn(cmds, format!("hongguo login: qrcode {err}"));
                self.set_login_stage(LoginStage::Failed, Some("没能获取登录二维码，请稍后重试"));
            }
        }
    }

    fn apply_qr_ticket(&mut self, token: String, qr_rows: Vec<String>, now: u64) {
        if let Some(login) = self.login.as_mut() {
            login.token = token;
            login.started_ms = now;
        }
        self.view.login = Some(LoginView {
            stage: LoginStage::Waiting,
            qr_rows,
            message: None,
        });
    }

    fn on_login_poll<H: Host>(
        &mut self,
        host: &mut H,
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        match outcome.and_then(|done| parse_check_qrconnect_response(&done.body)) {
            Ok(QrPollStatus::Waiting) => self.set_login_stage(LoginStage::Waiting, None),
            Ok(QrPollStatus::Scanned) => self.set_login_stage(LoginStage::Scanned, None),
            Ok(QrPollStatus::Cancelled) => self.set_login_stage(
                LoginStage::Failed,
                Some("已在手机上取消登录，可以刷新二维码重试"),
            ),
            Ok(QrPollStatus::Expired {
                refreshed: Some(ticket),
            }) => match png_to_qr_rows(&ticket.png) {
                Ok(rows) => {
                    let now = self.now_ms(host);
                    self.apply_qr_ticket(ticket.token, rows, now);
                }
                Err(_) => self.set_login_stage(LoginStage::Expired, None),
            },
            Ok(QrPollStatus::Expired { refreshed: None }) => {
                self.set_login_stage(LoginStage::Expired, None);
            }
            Ok(QrPollStatus::Confirmed { redirect_url }) => {
                self.set_login_stage(LoginStage::Confirming, None);
                match resolve_location(PASSPORT_HOME_URL, &redirect_url) {
                    Some(url) => self.follow_login_hop(host, url, cmds),
                    None => self.fetch_account_info(host, cmds),
                }
            }
            Err(err) => {
                // Transient: the modal timer polls again.
                log_warn(cmds, format!("hongguo login: poll {err}"));
                if let Some(view) = self.view.login.as_mut() {
                    view.message = Some(LOGIN_RETRY_MESSAGE.to_string());
                }
            }
        }
    }

    /// Follows one redirect of the confirmed login by hand, so every hop's cookies are kept and
    /// cookies never leave `hongguoduanju.com`.
    fn follow_login_hop<H: Host>(
        &mut self,
        host: &mut H,
        url: String,
        cmds: &mut Vec<HostCommand>,
    ) {
        let Some(login) = self.login.as_mut() else {
            return;
        };
        if login.hops >= MAX_LOGIN_REDIRECT_HOPS || !is_login_hop_allowed(&url) {
            self.fetch_account_info(host, cmds);
            return;
        }
        login.hops += 1;
        let attempt = login.attempt;
        match build_login_hop_request(&url, &login.jar) {
            Ok(spec) => {
                if let Err(code) = self.start_http(
                    host,
                    spec,
                    HttpJobKind::LoginHop { attempt, url },
                    MAX_LOGIN_BODY_BYTES,
                    false,
                    None,
                ) {
                    log_warn(
                        cmds,
                        format!("hongguo login: redirect not submitted ({code:?})"),
                    );
                    self.set_login_stage(LoginStage::Failed, Some(LOGIN_FAILED_MESSAGE));
                }
            }
            Err(err) => {
                log_warn(cmds, format!("hongguo login: {err}"));
                self.fetch_account_info(host, cmds);
            }
        }
    }

    fn on_login_hop<H: Host>(
        &mut self,
        host: &mut H,
        url: &str,
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        match outcome {
            Ok(done) => {
                let next = (300..400)
                    .contains(&done.status)
                    .then(|| response_location(&done.headers))
                    .flatten()
                    .and_then(|location| resolve_location(url, location));
                match next {
                    Some(next) => self.follow_login_hop(host, next, cmds),
                    None => self.fetch_account_info(host, cmds),
                }
            }
            Err(err) => {
                log_warn(cmds, format!("hongguo login: redirect {err}"));
                self.fetch_account_info(host, cmds);
            }
        }
    }

    fn fetch_account_info<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        let Some(login) = self.login.as_ref() else {
            return;
        };
        if !login.jar.has_session() {
            log_warn(cmds, "hongguo login: finished without a session cookie");
            self.set_login_stage(LoginStage::Failed, Some(LOGIN_FAILED_MESSAGE));
            return;
        }
        let attempt = login.attempt;
        let spec = build_account_info_request(&login.jar.header());
        if let Err(code) = self.start_http(
            host,
            spec,
            HttpJobKind::AccountInfo { attempt },
            MAX_LOGIN_BODY_BYTES,
            false,
            None,
        ) {
            log_warn(
                cmds,
                format!("hongguo login: account info not submitted ({code:?})"),
            );
            self.set_login_stage(LoginStage::Failed, Some(LOGIN_FAILED_MESSAGE));
        }
    }

    fn on_account_info<H: Host>(
        &mut self,
        host: &mut H,
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let Some(login) = self.login.as_ref() else {
            return;
        };
        let attempt = login.attempt;
        let finished = outcome
            .and_then(|done| parse_account_info_response(&done.body))
            .and_then(|info| {
                let raw = encode_credential(&info.uid, &login.jar, login.tt_token.as_deref())?;
                let credential = decode_credential(&raw)?;
                Ok((info, raw, credential))
            });
        let (info, raw, credential) = match finished {
            Ok(finished) => finished,
            Err(err) => {
                log_warn(cmds, format!("hongguo login: {err}"));
                self.set_login_stage(LoginStage::Failed, Some(LOGIN_FAILED_MESSAGE));
                return;
            }
        };
        let profile = AccountProfile {
            uid: info.uid,
            name: info.name,
            logged_in_at_ms: self.now_ms(host),
        };
        match ops::secret_write(
            host,
            CredentialBucket::Plugin,
            ACCOUNT_SECRET_KEY,
            Some(raw),
        ) {
            Ok(op) => {
                self.secret_write_ops.insert(
                    op,
                    SecretWrite::Login {
                        attempt,
                        profile,
                        credential,
                    },
                );
            }
            Err(code) => {
                log_warn(
                    cmds,
                    format!("hongguo login: secret write not submitted ({code:?})"),
                );
                self.set_login_stage(LoginStage::Failed, Some(CREDENTIAL_SAVE_FAILED_MESSAGE));
            }
        }
    }

    /// The host finished a secret-store write.
    pub(super) fn on_secret_written<H: Host>(
        &mut self,
        host: &mut H,
        write: SecretWrite,
        stored: bool,
        cmds: &mut Vec<HostCommand>,
    ) {
        let SecretWrite::Login {
            attempt,
            profile,
            credential,
        } = write
        else {
            return;
        };
        if !self.login.as_ref().is_some_and(|l| l.attempt == attempt) {
            // Cancelled while the credential was being saved: do not leave it behind.
            if stored {
                self.clear_secret(host);
            }
            return;
        }
        if !stored {
            self.set_login_stage(LoginStage::Failed, Some(CREDENTIAL_SAVE_FAILED_MESSAGE));
            self.push_ui_refresh(cmds);
            return;
        }
        let return_to = self.login.take().map_or(ModalKind::None, |l| l.return_to);
        self.view.login = None;
        // A credential read or cloud call still in flight belongs to the previous login.
        self.secret_read_op = None;
        self.stop_cloud(host, cmds);
        if self
            .persisted
            .account
            .as_ref()
            .is_some_and(|old| old.uid != profile.uid)
        {
            // Another account: the old bookshelf markers do not apply to it.
            self.persisted.forget_account();
            self.unavailable_meta_ids.clear();
        }
        self.persisted.account = Some(profile);
        self.persisted.prune();
        self.credential = Some(credential);
        self.view.cloud = CloudView {
            ready: true,
            ..CloudView::default()
        };
        self.save_state(host, true);
        cmds.push(toast("已登录红果账号"));
        self.return_from_login(host, return_to, cmds);
        if self.persisted.settings.cloud_sync {
            self.start_sync(host, cmds);
        }
        self.push_ui_refresh(cmds);
    }

    fn set_login_stage(&mut self, stage: LoginStage, message: Option<&str>) {
        if let Some(view) = self.view.login.as_mut() {
            view.stage = stage;
            view.message = message.map(str::to_string);
        }
    }

    // -----------------------------------------------------------------------
    // Logout & stored credential
    // -----------------------------------------------------------------------

    /// Forgets the account on this machine. Local favorites and history stay.
    pub(super) fn logout<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        if self.persisted.account.is_none() && self.credential.is_none() {
            return;
        }
        if let Some(cred) = self.credential.take() {
            // Best effort: also end the web session. Its answer (a redirect) is ignored.
            let _ = self.start_http(
                host,
                build_logout_request(&cred.cookie),
                HttpJobKind::Logout,
                MAX_LOGIN_BODY_BYTES,
                false,
                None,
            );
        }
        self.stop_cloud(host, cmds);
        self.unavailable_meta_ids.clear();
        self.secret_read_op = None;
        self.clear_secret(host);
        self.persisted.forget_account();
        self.view.cloud = CloudView::default();
        self.save_state(host, true);
        cmds.push(toast("已退出红果账号，本机的收藏和观看记录都还在"));
        if self.modal == ModalKind::Settings {
            self.open_settings(host, cmds);
        }
        self.push_ui_refresh(cmds);
    }

    fn clear_secret<H: Host>(&mut self, host: &mut H) {
        if let Ok(op) = ops::secret_write(host, CredentialBucket::Plugin, ACCOUNT_SECRET_KEY, None)
        {
            self.secret_write_ops.insert(op, SecretWrite::Clear);
        }
    }

    /// Reads the stored credential of the persisted account (once, after plugin state loaded).
    pub(super) fn load_credential<H: Host>(&mut self, host: &mut H) {
        if self.persisted.account.is_none()
            || self.credential.is_some()
            || self.secret_read_op.is_some()
        {
            return;
        }
        match ops::secret_read(host, CredentialBucket::Plugin, ACCOUNT_SECRET_KEY) {
            Ok(op) => self.secret_read_op = Some(op),
            Err(_) => self.mark_relogin(),
        }
    }

    pub(super) fn on_credential_read<H: Host>(
        &mut self,
        host: &mut H,
        result: Value,
        cmds: &mut Vec<HostCommand>,
    ) {
        let Some(uid) = self.persisted.account.as_ref().map(|a| a.uid.clone()) else {
            return;
        };
        let raw = completed::<StoreRead>(result)
            .ok()
            .and_then(|read| read.store_value);
        match raw.as_deref().map(decode_credential) {
            Some(Ok(cred)) if cred.uid == uid => {
                self.credential = Some(cred);
                self.view.cloud.ready = true;
                if self.persisted.settings.cloud_sync {
                    self.start_sync(host, cmds);
                }
            }
            _ => self.mark_relogin(),
        }
        self.push_ui_refresh(cmds);
    }

    fn mark_relogin(&mut self) {
        self.view.cloud.ready = true;
        self.view.cloud.relogin = true;
        self.view.cloud.error = Some(RELOGIN_MESSAGE.to_string());
    }

    // -----------------------------------------------------------------------
    // Cloud sync
    // -----------------------------------------------------------------------

    /// Background uploads (favorite toggles, watch progress) are on.
    fn cloud_writable(&self) -> bool {
        self.persisted.settings.cloud_sync && self.credential.is_some() && !self.view.cloud.relogin
    }

    /// Merges the account's bookshelf and watch history into local state, then uploads local
    /// favorites the account does not have yet.
    pub(super) fn start_sync<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        if self.view.cloud.syncing || self.credential.is_none() {
            return;
        }
        self.cloud_round = self.cloud_round.wrapping_add(1);
        let round = Some(self.cloud_round);
        // Held until both lists are requested, so a call failing at once cannot end the round.
        self.cloud_round_pending = 1;
        self.cloud_round_error = None;
        self.view.cloud.syncing = true;
        self.view.cloud.relogin = false;
        self.view.cloud.error = None;
        self.run_cloud(host, CloudCall::FavoritesList, round, cmds);
        self.run_cloud(host, CloudCall::HistoryList, round, cmds);
        self.cloud_call_done(host, round, None, cmds);
    }

    fn stop_cloud<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        self.close_jobs(host, |job| matches!(job.kind, HttpJobKind::Cloud { .. }));
        self.pending_after_device
            .retain(|work| !matches!(work, DeviceWork::Cloud { .. }));
        self.pending_cloud_calls.clear();
        self.cloud_round = self.cloud_round.wrapping_add(1);
        self.cloud_round_pending = 0;
        self.cloud_round_error = None;
        self.view.cloud.syncing = false;
        // Nothing will answer the parked resolves now; let them play from local history.
        self.history_fetch_done(host, cmds);
    }

    /// Downloads the account's watch history when the last download is older than `max_age_ms`.
    pub(super) fn refresh_history_if_stale<H: Host>(
        &mut self,
        host: &mut H,
        max_age_ms: u64,
        cmds: &mut Vec<HostCommand>,
    ) {
        if self.history_fetch_in_flight
            || self.view.cloud.syncing
            || self.credential.is_none()
            || self.view.cloud.relogin
            || !self.persisted.settings.cloud_sync
        {
            return;
        }
        let now = self.now_ms(host);
        if self.last_history_fetch_ms != 0
            && now.saturating_sub(self.last_history_fetch_ms) < max_age_ms
        {
            return;
        }
        self.run_cloud(host, CloudCall::HistoryList, None, cmds);
    }

    /// A watch-history download ended (any outcome): parked resolves go on.
    pub(super) fn history_fetch_done<H: Host>(
        &mut self,
        host: &mut H,
        cmds: &mut Vec<HostCommand>,
    ) {
        self.history_fetch_in_flight = false;
        for pipeline in std::mem::take(&mut self.history_waiters) {
            self.ensure_device_or_run(host, DeviceWork::Resolve(Box::new(pipeline)), cmds);
        }
    }

    pub(super) fn active_cloud_count(&self) -> usize {
        let in_http = self
            .in_flight_http
            .values()
            .filter(|job| matches!(job.kind, HttpJobKind::Cloud { .. }))
            .count();
        let in_dev = self
            .pending_after_device
            .iter()
            .filter(|work| matches!(work, DeviceWork::Cloud { .. }))
            .count();
        in_http + in_dev
    }

    /// Dispatches queued cloud calls up to [`MAX_IN_FLIGHT_CLOUD_HTTP`], keeping non-metadata
    /// calls prioritized and never exceeding Iris's per-plugin `ControlHttp` quota.
    pub(super) fn pump_cloud_queue<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        while self.active_cloud_count() < MAX_IN_FLIGHT_CLOUD_HTTP {
            let Some((call, round)) = self.pending_cloud_calls.pop_front() else {
                break;
            };
            self.ensure_device_or_run(host, DeviceWork::Cloud { call, round }, cmds);
        }
    }

    fn run_cloud<H: Host>(
        &mut self,
        host: &mut H,
        call: CloudCall,
        round: Option<u64>,
        cmds: &mut Vec<HostCommand>,
    ) {
        if round.is_some() {
            self.cloud_round_pending += 1;
        }
        if matches!(call, CloudCall::HistoryList) {
            self.history_fetch_in_flight = true;
            self.last_history_fetch_ms = self.now_ms(host);
        }
        if call.is_best_effort() {
            self.pending_cloud_calls.push_back((call, round));
        } else if let Some(pos) = self
            .pending_cloud_calls
            .iter()
            .position(|(queued, _)| queued.is_best_effort())
        {
            self.pending_cloud_calls.insert(pos, (call, round));
        } else {
            self.pending_cloud_calls.push_back((call, round));
        }
        self.pump_cloud_queue(host, cmds);
    }

    /// Signs and sends one cloud call (the App API needs the anonymous device session).
    pub(super) fn start_cloud_call<H: Host>(
        &mut self,
        host: &mut H,
        device: &DeviceSession,
        call: CloudCall,
        round: Option<u64>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let is_history_list = matches!(call, CloudCall::HistoryList);
        let label = call.label();
        let best_effort = call.is_best_effort();
        let Some(cred) = self.credential.clone() else {
            // Logged out while the device session was being registered.
            if is_history_list {
                self.history_fetch_done(host, cmds);
            }
            self.cloud_call_done(host, round, None, cmds);
            return;
        };
        let now = self.now_ms(host);
        let built = self.with_rng(host, |rng| match &call {
            CloudCall::FavoritesList => build_bookshelf_list_request(device, &cred, now, rng),
            CloudCall::FavoritesUpdate { ops } => {
                build_bookshelf_update_request(device, &cred, ops, now, rng)
            }
            CloudCall::HistoryList => build_history_list_request(device, &cred, now, rng),
            CloudCall::HistoryUpdate(row) => {
                build_history_update_request(device, &cred, row, now, rng)
            }
            CloudCall::SeriesMeta { ids } => build_series_meta_request(device, ids, now, rng),
        });
        let failure = match built {
            Ok(spec) => match self.start_http(
                host,
                spec,
                HttpJobKind::Cloud { call, round },
                MAX_API_BODY_BYTES,
                false,
                None,
            ) {
                Ok(_) => return,
                Err(code) => CloudError::Http(HttpFailure::Operation("http_start", code)),
            },
            Err(err) => CloudError::Other(err),
        };
        log_warn(cmds, format!("hongguo cloud ({label}): {failure}"));
        if is_history_list {
            self.history_fetch_done(host, cmds);
        }
        let round_failure = (!best_effort).then_some(failure);
        self.cloud_call_done(host, round, round_failure, cmds);
    }

    pub(super) fn on_cloud_finished<H: Host>(
        &mut self,
        host: &mut H,
        call: CloudCall,
        round: Option<u64>,
        outcome: Result<HttpDone, HttpFailure>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let is_history_list = matches!(call, CloudCall::HistoryList);
        self.finish_cloud_call(host, call, round, outcome, cmds);
        if is_history_list {
            self.history_fetch_done(host, cmds);
        }
        self.pump_cloud_queue(host, cmds);
    }

    fn finish_cloud_call<H: Host>(
        &mut self,
        host: &mut H,
        call: CloudCall,
        round: Option<u64>,
        outcome: Result<HttpDone, HttpFailure>,
        cmds: &mut Vec<HostCommand>,
    ) {
        if self.credential.is_none() {
            // Logged out while the call was in flight.
            return;
        }
        let label = call.label();
        let best_effort = call.is_best_effort();
        let done = match outcome {
            Ok(done) => done,
            Err(err) => {
                log_warn(cmds, format!("hongguo cloud ({label}): {err}"));
                let round_failure = (!best_effort).then_some(CloudError::Http(err));
                self.cloud_call_done(host, round, round_failure, cmds);
                return;
            }
        };
        if matches!(call, CloudCall::FavoritesList | CloudCall::HistoryList)
            && response_header(&done.headers, "x-tt-agw-login") == Some("0")
        {
            log_warn(
                cmds,
                format!(
                    "hongguo cloud ({label}): server returned x-tt-agw-login=0 (session treated as anonymous)"
                ),
            );
        }
        let body = done.body;
        let result = match call {
            CloudCall::FavoritesList => parse_bookshelf_list(&body)
                .map(|rows| self.merge_cloud_bookshelf(host, &rows, round, cmds)),
            CloudCall::FavoritesUpdate { ops } => {
                parse_cloud_ack(&body).map(|()| self.ack_favorite_ops(host, &ops, cmds))
            }
            CloudCall::HistoryList => {
                parse_history_list(&body).map(|rows| self.persisted.merge_cloud_history(rows))
            }
            CloudCall::HistoryUpdate(_) => parse_cloud_ack(&body),
            CloudCall::SeriesMeta { ids } => parse_series_meta(&body).map(|metas| {
                self.persisted.apply_series_meta(&metas);
                self.absorb_seasons_from_metas(&metas);
                for sid in ids {
                    let resolved = metas
                        .iter()
                        .any(|m| m.series_id == sid && !m.title.trim().is_empty());
                    if !resolved {
                        self.remember_unavailable_meta(&sid);
                    }
                }
            }),
        };
        let round_failure = match result {
            Ok(()) => {
                self.save_state(host, false);
                None
            }
            Err(CloudError::NotLoggedIn) => Some(CloudError::NotLoggedIn),
            Err(err) => {
                log_warn(cmds, format!("hongguo cloud ({label}): {err}"));
                (!best_effort).then_some(err)
            }
        };
        self.cloud_call_done(host, round, round_failure, cmds);
    }

    fn remember_unavailable_meta(&mut self, series_id: &str) {
        if self.unavailable_meta_ids.len() >= MAX_UNAVAILABLE_META_IDS {
            return;
        }
        self.unavailable_meta_ids.insert(series_id.to_string());
    }

    fn merge_cloud_bookshelf<H: Host>(
        &mut self,
        host: &mut H,
        rows: &[(String, u64)],
        round: Option<u64>,
        cmds: &mut Vec<HostCommand>,
    ) {
        self.persisted.merge_cloud_favorites(rows);
        let mut ops: Vec<(String, bool)> = self
            .persisted
            .unsynced_favorites()
            .into_iter()
            .map(|sid| (sid, true))
            .collect();
        ops.extend(
            self.persisted
                .pending_unfavorites
                .iter()
                .map(|sid| (sid.clone(), false)),
        );
        for chunk in ops.chunks(UPDATE_BATCH) {
            self.run_cloud(
                host,
                CloudCall::FavoritesUpdate {
                    ops: chunk.to_vec(),
                },
                round,
                cmds,
            );
        }
        let missing: Vec<String> = self
            .persisted
            .favorites_missing_meta()
            .into_iter()
            .filter(|sid| !self.unavailable_meta_ids.contains(sid))
            .collect();
        for ids in missing.chunks(META_BATCH).take(MAX_META_BATCHES) {
            self.run_cloud(
                host,
                CloudCall::SeriesMeta { ids: ids.to_vec() },
                round,
                cmds,
            );
        }
    }

    fn ack_favorite_ops<H: Host>(
        &mut self,
        host: &mut H,
        ops: &[(String, bool)],
        cmds: &mut Vec<HostCommand>,
    ) {
        let (added, removed): (Vec<_>, Vec<_>) = ops.iter().cloned().partition(|(_, add)| *add);
        let added: Vec<String> = added.into_iter().map(|(sid, _)| sid).collect();
        let removed: Vec<String> = removed.into_iter().map(|(sid, _)| sid).collect();
        self.persisted.mark_favorites_synced(&added);
        self.persisted.clear_pending_unfavorites(&removed);
        // Favorited again while its removal was in flight: upload it again next round.
        for fav in &mut self.persisted.favorites {
            if removed.contains(&fav.series_id) {
                fav.synced = false;
            }
        }
        // Unfavorited while its upload was in flight: take it back off the bookshelf.
        let stale: Vec<(String, bool)> = added
            .into_iter()
            .filter(|sid| !self.persisted.is_favorite(sid))
            .map(|sid| (sid, false))
            .collect();
        if stale.is_empty() {
            return;
        }
        for (sid, _) in &stale {
            self.persisted.remember_unfavorite(sid);
        }
        if self.cloud_writable() {
            self.run_cloud(host, CloudCall::FavoritesUpdate { ops: stale }, None, cmds);
        }
    }

    /// Bookkeeping after every cloud call: relogin state, and the end of a sync round.
    pub(super) fn cloud_call_done<H: Host>(
        &mut self,
        host: &mut H,
        round: Option<u64>,
        failure: Option<CloudError>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let current = round.is_some() && round == Some(self.cloud_round);
        match failure {
            Some(CloudError::NotLoggedIn) => self.mark_relogin(),
            Some(detail) if current => {
                self.cloud_round_error
                    .get_or_insert_with(|| format_sync_error(&detail));
            }
            _ => {}
        }
        if current && self.cloud_round_pending > 0 {
            self.cloud_round_pending -= 1;
            if self.cloud_round_pending == 0 {
                self.view.cloud.syncing = false;
                let error = self.cloud_round_error.take();
                if !self.view.cloud.relogin {
                    if error.is_none() {
                        self.persisted.last_cloud_sync_ms = self.now_ms(host);
                    }
                    self.view.cloud.error = error;
                }
                self.save_state(host, false);
            }
        }
        self.push_ui_refresh(cmds);
    }

    /// Uploads the playing episode and how far it got to the account's watch history.
    pub(super) fn upload_watch_progress<H: Host>(
        &mut self,
        host: &mut H,
        position_ms: u64,
        cmds: &mut Vec<HostCommand>,
    ) {
        if !self.cloud_writable() {
            return;
        }
        let Some(np) = self
            .view
            .now_playing
            .as_ref()
            .filter(|np| !np.series_id.is_empty() && !np.vid.is_empty())
        else {
            return;
        };
        let row = HistoryUpload {
            series_id: np.series_id.clone(),
            vid: np.vid.clone(),
            episode_index: np.episode_index.max(1),
            episode_count: np.episode_count,
            position_ms,
            duration_ms: (np.duration_secs.max(0.0) * 1000.0) as u64,
            is_multi_season: np.is_multi_season,
            season_index: np.season_index.unwrap_or(0),
        };
        self.run_cloud(host, CloudCall::HistoryUpdate(row), None, cmds);
    }

    /// Toggles a favorite (with an OSD), and mirrors it to the account's bookshelf.
    pub(super) fn toggle_favorite_entry<H: Host>(
        &mut self,
        host: &mut H,
        entry: FavoriteEntry,
        cmds: &mut Vec<HostCommand>,
    ) {
        let series_id = entry.series_id.clone();
        let added = self.persisted.toggle_favorite(entry);
        self.save_state(host, true);
        cmds.push(playback::show_osd(if added {
            "已收藏"
        } else {
            "已取消收藏"
        }));
        if self.cloud_writable() {
            let op = if added {
                Some((series_id, true))
            } else if self.persisted.pending_unfavorites.contains(&series_id) {
                Some((series_id, false))
            } else {
                None
            };
            if let Some(op) = op {
                self.run_cloud(
                    host,
                    CloudCall::FavoritesUpdate { ops: vec![op] },
                    None,
                    cmds,
                );
            }
        }
        self.push_ui_refresh(cmds);
    }
}

fn response_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// Formats a concise, safe user-facing sync failure hint without exposing URLs or credentials.
fn format_sync_error(error: &CloudError) -> String {
    match error {
        CloudError::OversizedList(_) => format!(
            "同步没有完成（红果返回的列表条数超过 {} 条上限），请检查插件更新",
            crate::account::cloud::MAX_CLOUD_ROWS
        ),
        CloudError::InvalidList(_) => "同步没有完成（红果返回的列表格式异常），请稍后重试".into(),
        CloudError::IncompleteBookshelf => {
            "同步没有完成（红果返回的书架不完整），请稍后重试".into()
        }
        CloudError::Service(100103) => "同步请求参数被拒绝（100103），请检查红果插件更新".into(),
        CloudError::Service(101000) => "红果服务暂时不可用（101000），请稍后再同步".into(),
        CloudError::Service(code) => format!("同步没有完成（服务端错误 {code}），请稍后重试"),
        CloudError::DeviceUnavailable => "同步没有完成（设备会话初始化失败），请稍后重试".into(),
        CloudError::Http(HttpFailure::Status(code)) => {
            format!("同步没有完成（HTTP {code}），请稍后重试")
        }
        CloudError::Http(HttpFailure::Operation(_, ErrorCode::Timeout)) => {
            "同步没有完成（请求超时），请稍后重试".into()
        }
        CloudError::Http(HttpFailure::Operation(
            _,
            ErrorCode::QuotaExceeded | ErrorCode::Backpressure,
        )) => "同步没有完成（请求繁忙），请稍后重试".into(),
        CloudError::Http(HttpFailure::Operation(_, ErrorCode::IoError | ErrorCode::Denied)) => {
            "同步没有完成（网络连接失败），请稍后重试".into()
        }
        _ => SYNC_FAILED_MESSAGE.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_hints_use_typed_codes_and_ignore_diagnostic_text() {
        assert_eq!(
            format_sync_error(&CloudError::Http(HttpFailure::Status(503))),
            "同步没有完成（HTTP 503），请稍后重试"
        );
        assert_eq!(
            format_sync_error(&CloudError::Http(HttpFailure::Operation(
                "http_read",
                ErrorCode::Timeout
            ))),
            "同步没有完成（请求超时），请稍后重试"
        );
        for detail in ["cloud error 100103", "HTTP 503", "private Timeout"] {
            assert_eq!(
                format_sync_error(&CloudError::Other(detail.into())),
                SYNC_FAILED_MESSAGE
            );
        }
    }
}
