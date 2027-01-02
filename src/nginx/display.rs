//! Browser diagnostics are observation-only. The authenticated context, never a
//! browser-supplied ID or message, determines which flow receives an event.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report<'a> {
    event: Display,
    token: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Display {
    Viewed,
    Hidden,
    ImageError,
    LoadError,
    Pagehide,
    ReportDenied,
    ReportError,
}

impl Display {
    fn name(&self) -> &'static str {
        match self {
            Self::Viewed => "botfilter.challenge_viewed",
            Self::Hidden => "botfilter.challenge_hidden",
            Self::ImageError => "botfilter.challenge_image_error",
            Self::LoadError => "botfilter.challenge_load_error",
            Self::Pagehide => "botfilter.challenge_pagehide",
            Self::ReportDenied => "botfilter.challenge_report_denied",
            Self::ReportError => "botfilter.challenge_report_error",
        }
    }
}

pub(super) fn rejected(worker: &Worker, detail: &'static str) {
    if let Some(sink) = &worker.observation {
        sink.record_display_rejection(detail);
    }
}

fn finish(request: &mut http::Request, worker: &Worker, raw: *mut ngx_http_request_t) -> Status {
    let runtime = &worker.runtime;
    let Some(bytes) = (unsafe { read_body(raw, runtime.config().max_verify_body_bytes) }) else {
        return HTTPStatus::BAD_REQUEST.into();
    };
    let Ok(report) = serde_json::from_slice::<Report>(&bytes) else {
        return HTTPStatus::BAD_REQUEST.into();
    };
    let ua = request
        .user_agent()
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let verifier = runtime.verifier();
    let flow = match report.event {
        // Only a task issued by this server can count as displayed or decoded.
        Display::Viewed | Display::Hidden | Display::ImageError => {
            match verifier.ticket_flow(report.token, ua, now) {
                Ok(Some(flow)) => flow,
                result => {
                    let detail = match result {
                        Err(err) => err.as_str(),
                        _ => "no_flow",
                    };
                    rejected(worker, detail);
                    return denied(request);
                }
            }
        }
        // May fire before the response body reaches the browser, or if the
        // server could not accept the task ticket. Never count these as views.
        Display::LoadError | Display::Pagehide | Display::ReportDenied | Display::ReportError => {
            let Ok(flow) = verifier.open_flow(report.token, ua, now) else {
                rejected(worker, "invalid_flow");
                return denied(request);
            };
            flow
        }
    };
    record_funnel(worker, report.event.name(), &flow, None);
    HTTPStatus(204).into()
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
