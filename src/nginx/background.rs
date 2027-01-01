//! Serve the original document while its first browser check is pending.
//! Only HTTP responses selected by Nginx's HTML filter can start the clock.
use super::*;

pub(super) fn arm(request: &http::Request) -> bool {
    let ctx = RequestContext {
        background: true,
        background_id: ngx_str_t::default(),
        status: CrawlerStatus::NotClaimed,
        engine: [0; MAX_ENGINE_LEN],
        len: 0,
    };
    let storage = request.pool().alloc_type::<RequestContext>();
    if storage.is_null() {
        return false;
    }
    unsafe { storage.write(ctx) };
    request.set_module_ctx(storage.cast(), Module::module());
    true
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

fn marker(
    request: &http::Request,
    runtime: &Runtime,
    ua: &str,
    now: u64,
) -> Option<BackgroundCheck> {
    let token = session_cookie(request, &runtime.config().cookie_name)?;
    runtime.verifier().open_background(token, ua, now).ok()
}

fn save(request: &mut http::Request, runtime: &Runtime, check: &BackgroundCheck) -> bool {
    let Ok(value) = runtime.verifier().seal_background(check) else {
        return false;
    };
    set_session_cookie(
        request,
        &runtime.config().cookie_name,
        &runtime.config().cookie_domain,
        &value,
    )
}

pub(super) fn prepare_html(request: &mut http::Request) -> Result<bool, ()> {
    let Some(ctx) = request
        .get_module_ctx::<RequestContext>(Module::module())
        .copied()
    else {
        return Ok(false);
    };
    if !ctx.background
        || request.header_only()
        || request.as_ref().headers_out.status != 200
        || (0..b"<head>".len() as i64).contains(&request.as_ref().headers_out.content_length_n)
        || request.headers_out_iterator().any(|(name, _)| {
            name.to_str().is_ok_and(|s| {
                s.eq_ignore_ascii_case("content-encoding")
                    || s.eq_ignore_ascii_case("content-disposition")
            })
        })
    {
        return Ok(false);
    }
    if !ctx.background_id.data.is_null() {
        return Ok(true);
    }
    WORKER.with(|worker| {
        let worker = worker.borrow();
        let worker = worker.as_ref().ok_or(())?;
        let runtime = &worker.runtime;
        let ua = request
            .user_agent()
            .and_then(|u| u.to_str().ok())
            .unwrap_or("");
        let host = header(request, "host").unwrap_or("");
        let now = now_seconds();
        let existing = marker(request, runtime, ua, now);
        let fresh = existing.is_none();
        let check = if let Some(check) = existing {
            if check.flow.origin_host != host || check.state != BackgroundState::Pending {
                return Ok(false);
            }
            check
        } else {
            let ip = unsafe { NgxStr::from_ngx_str((*request.connection()).addr_text) }
                .to_str()
                .map_err(|_| ())?
                .parse()
                .map_err(|_| ())?;
            let context = runtime
                .browser_check_context(
                    ip,
                    header(request, "referer").is_none_or(str::is_empty),
                    BrowserGate::None,
                )
                .map_err(|_| ())?;
            let flow = runtime
                .verifier()
                .new_flow("background", host, "GET", ua, now, context)
                .map_err(|_| ())?;
            BackgroundCheck {
                flow,
                state: BackgroundState::Pending,
            }
        };
        let id = unsafe { ngx_str_t::from_str(request.pool().as_ptr(), &check.flow.id) };
        if id.data.is_null()
            || request
                .add_header_out("Cache-Control", "private, no-store")
                .is_none()
        {
            return Err(());
        }
        if fresh {
            if !save(request, runtime, &check) {
                return Err(());
            }
            record_funnel(worker, "botfilter.background_offered", &check.flow, None);
        }
        // Request-owned, drop-free data for the later body substitution.
        let storage = request.pool().alloc_type::<RequestContext>();
        if storage.is_null() {
            return Err(());
        }
        unsafe {
            storage.write(RequestContext {
                background_id: id,
                ..ctx
            })
        };
        request.set_module_ctx(storage.cast(), Module::module());
        Ok(true)
    })
}

// A late answer can race a navigation or another tab. Only the issuer
// owns the shared replay zone. Validators still enforce the deadline.
fn record_timeout(worker: &Worker, flow: &FlowContext, now: u64, detail: &str) {
    if worker.replay_zone.is_null() {
        return;
    }
    let key = format!("timeout:{}", flow.id);
    if matches!(
        unsafe { replay::consume(worker.replay_zone, &key, now, BACKGROUND_SECONDS) },
        replay::Result::Accepted
    ) {
        record_funnel(worker, "botfilter.background_timeout", flow, Some(detail));
    }
}

pub(super) fn enforce(
    worker: &Worker,
    check: &BackgroundCheck,
    decision: &mut Decision,
    now: u64,
) -> bool {
    let (action, reason) = match check.state {
        BackgroundState::Denied => (Action::Deny, "background_denied"),
        BackgroundState::Challenge => (Action::Challenge, "background_escalated"),
        BackgroundState::Pending if check.timed_out(now) => {
            record_timeout(worker, &check.flow, now, "next_request");
            (Action::Challenge, "background_timeout")
        }
        BackgroundState::Pending => return false,
    };
    decision.action = action;
    decision.reason = reason.into();
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    id: String,
    signals: BrowserCheckSignals,
}

fn finish(request: &mut http::Request, worker: &Worker, raw: *mut ngx_http_request_t) -> Status {
    let runtime = &worker.runtime;
    let Some(bytes) = (unsafe { read_body(raw, runtime.config().max_verify_body_bytes) }) else {
        return HTTPStatus::BAD_REQUEST.into();
    };
    let Ok(answer) = serde_json::from_slice::<Answer>(&bytes) else {
        return HTTPStatus::BAD_REQUEST.into();
    };
    let ua = request
        .user_agent()
        .and_then(|u| u.to_str().ok())
        .unwrap_or("");
    let now = now_seconds();
    let Some(mut check) = marker(request, runtime, ua, now) else {
        return HTTPStatus(409).into();
    };
    if check.flow.origin_host != header(request, "host").unwrap_or("")
        || check.flow.id != answer.id
        || check.state != BackgroundState::Pending
        || header(request, "sec-fetch-site").is_some_and(|site| site != "same-origin")
    {
        return HTTPStatus(409).into();
    }
    let Ok(decision) = runtime.evaluate_browser_check(ua, &check.flow, &answer.signals) else {
        return HTTPStatus::SERVICE_UNAVAILABLE.into();
    };
    // Only the first answer from concurrent tabs can change the session.
    let key = format!("background:{}", check.flow.id);
    match unsafe { replay::consume(worker.replay_zone, &key, now, BACKGROUND_SECONDS) } {
        replay::Result::Accepted => {}
        replay::Result::Reused => return HTTPStatus(409).into(),
        replay::Result::Full => return HTTPStatus::SERVICE_UNAVAILABLE.into(),
    }
    let expired = check.timed_out(now);
    let (event, detail) = if !decision.accepts_browser_check() {
        check.state = BackgroundState::Denied;
        ("botfilter.background_denied", decision.reason.as_str())
    } else if expired {
        check.state = BackgroundState::Challenge;
        ("botfilter.background_timeout", "late_answer")
    } else if decision.action == Action::Challenge {
        check.state = BackgroundState::Challenge;
        ("botfilter.background_escalated", decision.reason.as_str())
    } else {
        let Ok(session) = runtime.session_after_browser_check(ua, now) else {
            return HTTPStatus::SERVICE_UNAVAILABLE.into();
        };
        if !set_session_cookie(
            request,
            &runtime.config().cookie_name,
            &runtime.config().cookie_domain,
            &session,
        ) {
            return Status::NGX_ERROR;
        }
        record_funnel(
            worker,
            "botfilter.background_passed",
            &check.flow,
            Some(&decision.reason),
        );
        return respond(
            request,
            HTTPStatus::OK,
            "application/json",
            br#"{"ok":true}"#,
        );
    };
    if !save(request, runtime, &check) {
        return Status::NGX_ERROR;
    }
    if event == "botfilter.background_timeout" {
        record_timeout(worker, &check.flow, now, detail);
    } else {
        record_funnel(worker, event, &check.flow, Some(detail));
    }
    if check.state == BackgroundState::Denied {
        return denied(request);
    }
    respond(
        request,
        HTTPStatus::OK,
        "application/json",
        br#"{"challenge":true}"#,
    )
}

pub(super) unsafe extern "C" fn ready(raw: *mut ngx_http_request_t) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let request = unsafe { http::Request::from_ngx_http_request(raw) };
        WORKER.with(|worker| {
            let worker = worker.borrow();
            let Some(worker) = worker.as_ref() else {
                return HTTPStatus::SERVICE_UNAVAILABLE.into();
            };
            finish(request, worker, raw)
        })
    }));
    let status = result.unwrap_or_else(|_| HTTPStatus::INTERNAL_SERVER_ERROR.into());
    if status != Status::NGX_DONE {
        unsafe { ngx_http_finalize_request(raw, status.into()) };
    }
}
