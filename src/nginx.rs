//! NGINX access-phase adapter and asynchronous challenge verification.

use std::{
    cell::RefCell,
    ffi::{c_char, c_void},
    net::IpAddr,
    path::PathBuf,
    ptr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ngx::{
    core::{Buffer, NgxStr, Status},
    ffi::{
        NGX_CONF_TAKE1, NGX_HTTP_MAIN_CONF, NGX_HTTP_MAIN_CONF_OFFSET, NGX_HTTP_MODULE,
        NGX_HTTP_VAR_NOCACHEABLE, NGX_LOG_EMERG, NGX_PROCESS_HELPER, ngx_array_push, ngx_command_t,
        ngx_conf_t, ngx_cycle_t, ngx_event_t, ngx_hash_key, ngx_http_add_variable,
        ngx_http_finalize_request, ngx_http_get_variable, ngx_http_handler_pt, ngx_http_module_t,
        ngx_http_phases_NGX_HTTP_ACCESS_PHASE, ngx_http_read_client_request_body,
        ngx_http_request_t, ngx_http_variable_value_t, ngx_int_t, ngx_log_t, ngx_module_t,
        ngx_shm_zone_t, ngx_str_t, ngx_thread_pool_get, ngx_thread_pool_t, ngx_thread_task_alloc,
        ngx_thread_task_post,
    },
    http::{self, HTTPStatus, HttpModule, HttpModuleMainConf, NgxHttpCoreModule},
    ngx_conf_log_error, ngx_string,
};
use serde::Deserialize;

use crate::{
    browser_check::{self, Submission},
    config::{EnforcementMode, NodeMode},
    crawler::{CrawlerIdentity, MAX_ENGINE_LEN},
    policy::{Action, BrowserCheckSignals, CrawlerStatus, Decision},
    replay,
    runtime::{Incoming, PreparedRuntime, Runtime},
    telemetry::{
        Context as ObservationContext, FunnelEvent, Observation, ObservationSink,
        VerificationOutcome, diagnostic,
    },
    token::{
        BACKGROUND_SECONDS, BackgroundCheck, BackgroundState, BrowserGate, FlowContext, Tokens,
    },
};

mod background;

struct MainConf {
    prepared: Option<PreparedRuntime>,
    replay_zone: *mut ngx_shm_zone_t,
}
impl Default for MainConf {
    fn default() -> Self {
        Self {
            prepared: None,
            replay_zone: ptr::null_mut(),
        }
    }
}
struct Worker {
    runtime: Runtime,
    observation: Option<ObservationSink>,
    verification_pool: *mut ngx_thread_pool_t,
    replay_zone: *mut ngx_shm_zone_t,
}
thread_local! { static WORKER: RefCell<Option<Worker>> = const { RefCell::new(None) }; }

struct Module;
unsafe impl HttpModuleMainConf for Module {
    type MainConf = MainConf;
}
impl HttpModule for Module {
    fn module() -> &'static ngx_module_t {
        unsafe { &*ptr::addr_of!(ngx_http_botfilter_module) }
    }

    unsafe extern "C" fn preconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
        for (mut name, field) in [
            (ngx_string!("botfilter_crawler_status"), 0),
            (ngx_string!("botfilter_crawler_engine"), 1),
            (ngx_string!("botfilter_html_head"), 2),
            (ngx_string!("botfilter_background_id"), 3),
            (ngx_string!("botfilter_social_engine"), 4),
            (ngx_string!("botfilter_ai_engine"), 5),
        ] {
            let var =
                unsafe { ngx_http_add_variable(cf, &mut name, NGX_HTTP_VAR_NOCACHEABLE as _) };
            if var.is_null() {
                return Status::NGX_ERROR.into();
            }
            unsafe {
                (*var).get_handler = Some(botfilter_variable);
                (*var).data = field;
            }
        }
        Status::NGX_OK.into()
    }

    unsafe extern "C" fn postconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
        if Module::main_conf(unsafe { &*cf }).is_none_or(|config| config.prepared.is_none()) {
            ngx_conf_log_error!(NGX_LOG_EMERG, cf, "botfilter_config is required");
            return Status::NGX_ERROR.into();
        }
        let Some(main) = Module::main_conf_mut(unsafe { &*cf }) else {
            return Status::NGX_ERROR.into();
        };
        let Some(prepared) = main.prepared.as_ref() else {
            return Status::NGX_ERROR.into();
        };
        let config = prepared.config();
        if config.node_mode != NodeMode::Validator
            && config.enforcement_mode != EnforcementMode::Observe
        {
            let Some(zone) = (unsafe { replay::configure(cf, config) }) else {
                return Status::NGX_ERROR.into();
            };
            main.replay_zone = zone;
        }
        let Some(core) = NgxHttpCoreModule::main_conf_mut(unsafe { &*cf }) else {
            return Status::NGX_ERROR.into();
        };
        let handlers = &mut core.phases[ngx_http_phases_NGX_HTTP_ACCESS_PHASE as usize].handlers;
        let entry = unsafe { ngx_array_push(handlers).cast::<ngx_http_handler_pt>() };
        if entry.is_null() {
            return Status::NGX_ERROR.into();
        }
        unsafe {
            *entry = Some(access_handler);
        }
        Status::NGX_OK.into()
    }
}

static mut COMMANDS: [ngx_command_t; 2] = [
    ngx_command_t {
        name: ngx_string!("botfilter_config"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as usize,
        set: Some(set_config),
        conf: NGX_HTTP_MAIN_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t::empty(),
];

static CONTEXT: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: Some(Module::preconfiguration),
    postconfiguration: Some(Module::postconfiguration),
    create_main_conf: Some(Module::create_main_conf),
    init_main_conf: None,
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: None,
    merge_loc_conf: None,
};

ngx::ngx_modules!(ngx_http_botfilter_module);
#[used]
#[allow(non_upper_case_globals)]
pub static mut ngx_http_botfilter_module: ngx_module_t = ngx_module_t {
    ctx: &raw const CONTEXT as _,
    commands: unsafe { &raw mut COMMANDS[0] },
    type_: NGX_HTTP_MODULE as usize,
    init_module: Some(init_module),
    init_process: Some(init_process),
    exit_process: Some(exit_process),
    ..ngx_module_t::default()
};

unsafe extern "C" fn init_module(cycle: *mut ngx_cycle_t) -> ngx_int_t {
    let Some(main) = Module::main_conf(unsafe { &*cycle }) else {
        return Status::NGX_ERROR.into();
    };
    let Some(prepared) = main.prepared.as_ref() else {
        return Status::NGX_ERROR.into();
    };
    let config = prepared.config();
    if config.node_mode == NodeMode::Validator
        || config.enforcement_mode == EnforcementMode::Observe
    {
        return Status::NGX_OK.into();
    }
    let pool_name = &config.verification_thread_pool;
    let mut name = ngx_str_t {
        len: pool_name.len(),
        data: pool_name.as_ptr() as *mut u8,
    };
    if unsafe { ngx_thread_pool_get(cycle, &mut name) }.is_null() {
        diagnostic(format_args!(
            "botfilter: configured verification thread pool does not exist"
        ));
        return Status::NGX_ERROR.into();
    }
    Status::NGX_OK.into()
}

extern "C" fn set_config(
    cf: *mut ngx_conf_t,
    _: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let args: &[ngx_str_t] = unsafe { (*(*cf).args).as_slice() };
    let Ok(value) = args[1].to_str() else {
        return ngx::core::NGX_CONF_ERROR;
    };
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        ngx_conf_log_error!(
            NGX_LOG_EMERG,
            cf,
            "botfilter_config must be an absolute path to a valid configuration"
        );
        return ngx::core::NGX_CONF_ERROR;
    }
    let config = unsafe { &mut *conf.cast::<MainConf>() };
    if config.prepared.is_some() {
        return ngx::core::NGX_CONF_ERROR;
    }
    match PreparedRuntime::load(&path) {
        Ok(prepared) => config.prepared = Some(prepared),
        Err(error) => {
            diagnostic(format_args!("botfilter configuration failed: {error:#}"));
            return ngx::core::NGX_CONF_ERROR;
        }
    }
    ngx::core::NGX_CONF_OK
}

unsafe extern "C" fn init_process(cycle: *mut ngx_cycle_t) -> ngx_int_t {
    if unsafe { ngx::ffi::ngx_process } == NGX_PROCESS_HELPER as usize {
        return Status::NGX_OK.into();
    }
    let Some(main) = Module::main_conf(unsafe { &*cycle }) else {
        return Status::NGX_ERROR.into();
    };
    let Some(prepared) = main.prepared.as_ref() else {
        return Status::NGX_ERROR.into();
    };
    let instance = if main.replay_zone.is_null() {
        [0; 32]
    } else {
        let Some(nonce) = (unsafe { replay::instance_nonce(main.replay_zone) }) else {
            return Status::NGX_ERROR.into();
        };
        nonce
    };
    let config = prepared.config();
    let observation = match ObservationSink::stderr(
        config.node_mode,
        config.telemetry_queue_capacity,
        Duration::from_millis(config.telemetry_flush_interval_ms),
    ) {
        Ok(sink) => Some(sink),
        Err(error) => {
            diagnostic(format_args!(
                "botfilter telemetry initialization failed: {error}"
            ));
            None
        }
    };
    match Runtime::from_prepared(prepared, instance, observation.clone()) {
        Ok(runtime) => {
            if runtime.config().node_mode == NodeMode::Validator
                || runtime.config().enforcement_mode == EnforcementMode::Observe
            {
                WORKER.with(|worker| {
                    *worker.borrow_mut() = Some(Worker {
                        runtime,
                        observation,
                        verification_pool: ptr::null_mut(),
                        replay_zone: ptr::null_mut(),
                    })
                });
                return Status::NGX_OK.into();
            }
            let pool_name = &runtime.config().verification_thread_pool;
            let mut name = ngx_str_t {
                len: pool_name.len(),
                data: pool_name.as_ptr() as *mut u8,
            };
            let pool = unsafe { ngx_thread_pool_get(cycle, &mut name) };
            if pool.is_null() {
                diagnostic(format_args!(
                    "botfilter: configured verification thread pool does not exist"
                ));
                return Status::NGX_ERROR.into();
            }
            WORKER.with(|worker| {
                *worker.borrow_mut() = Some(Worker {
                    runtime,
                    observation,
                    verification_pool: pool,
                    replay_zone: main.replay_zone,
                })
            });
            Status::NGX_OK.into()
        }
        Err(error) => {
            diagnostic(format_args!(
                "botfilter worker initialization failed: {error:#}"
            ));
            Status::NGX_ERROR.into()
        }
    }
}

unsafe extern "C" fn exit_process(_: *mut ngx_cycle_t) {
    WORKER.with(|worker| *worker.borrow_mut() = None);
}

// A single request-owned snapshot keeps both variables consistent even when a
// DNS worker completes between proxy header evaluations.
#[derive(Clone, Copy)]
struct RequestContext {
    background: bool,
    background_id: ngx_str_t,
    status: CrawlerStatus,
    engine: [u8; MAX_ENGINE_LEN],
    len: usize,
}

fn store_crawler(request: &http::Request, identity: CrawlerIdentity<'_>) -> bool {
    let Some(engine) = identity.engine else {
        request.set_module_ctx(ptr::null_mut(), Module::module());
        return true;
    };
    let mut ctx = RequestContext {
        background: false,
        background_id: ngx_str_t::default(),
        status: identity.status,
        engine: [0; MAX_ENGINE_LEN],
        len: engine.len(),
    };
    ctx.engine[..engine.len()].copy_from_slice(engine.as_bytes());
    let storage = request.pool().alloc_type::<RequestContext>();
    if storage.is_null() {
        return false;
    }
    // The request pool owns the initialized, drop-free context until teardown.
    unsafe { storage.write(ctx) };
    request.set_module_ctx(storage.cast(), Module::module());
    true
}

unsafe extern "C" fn botfilter_variable(
    raw: *mut ngx_http_request_t,
    value: *mut ngx_http_variable_value_t,
    field: usize,
) -> ngx_int_t {
    let request = unsafe { http::Request::from_ngx_http_request(raw) };
    if matches!(field, 4 | 5) {
        // limit_req runs before access. This variable never authenticates the client.
        let engine = request
            .user_agent()
            .and_then(|ua| ua.to_str().ok())
            .and_then(if field == 4 {
                crate::social::engine
            } else {
                crate::ai::engine
            })
            .unwrap_or("");
        return unsafe { variable_value(value, engine.as_bytes()) };
    }
    if field == 2 {
        // The sub_filter module evaluates its dynamic match in the response
        // header filter, before committing cookies or starting compression.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            background::prepare_html(request)
        }));
        let Ok(Ok(enabled)) = result else {
            return Status::NGX_ERROR.into();
        };
        return unsafe { variable_value(value, if enabled { b"<head>" } else { b"" }) };
    }
    let ctx = request.get_module_ctx::<RequestContext>(Module::module());
    let bytes: &[u8] = match (field, ctx) {
        (3, Some(c)) if !c.background_id.data.is_null() => c.background_id.as_bytes(),
        (3, _) => b"",
        // A background check also owns a context, but has no crawler engine.
        // An empty value would make nginx drop the header and disable analytics.
        (1, Some(c)) if c.len > 0 => &c.engine[..c.len],
        (1, _) => b"none",
        _ => match ctx.map(|c| c.status).unwrap_or(CrawlerStatus::NotClaimed) {
            CrawlerStatus::NotClaimed => b"not_claimed",
            CrawlerStatus::Pending => b"pending",
            CrawlerStatus::Verified => b"verified",
            CrawlerStatus::Impersonated => b"impersonated",
            CrawlerStatus::Social => b"social",
            CrawlerStatus::Ai => b"ai",
        },
    };
    unsafe { variable_value(value, bytes) }
}

unsafe fn variable_value(value: *mut ngx_http_variable_value_t, bytes: &[u8]) -> ngx_int_t {
    // Values reference static data or the request pool. Do not cache a lookup
    // made during the rewrite phase, before the access handler has run.
    // NGINX may supply uninitialized space. Initialize all bitfields before setting them.
    let mut out: ngx_http_variable_value_t = unsafe { std::mem::zeroed() };
    out.data = bytes.as_ptr().cast_mut();
    out.set_len(bytes.len() as u32);
    out.set_valid(1);
    out.set_no_cacheable(1);
    unsafe { value.write(out) };
    Status::NGX_OK.into()
}

unsafe extern "C" fn access_handler(raw: *mut ngx_http_request_t) -> ngx_int_t {
    let request = unsafe { http::Request::from_ngx_http_request(raw) };
    let observe = WORKER.with(|worker| {
        worker.borrow().as_ref().is_some_and(|worker| {
            worker.runtime.config().enforcement_mode == EnforcementMode::Observe
        })
    });
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(request)));
    if observe {
        Status::NGX_DECLINED.into()
    } else {
        result
            .unwrap_or_else(|_| HTTPStatus::INTERNAL_SERVER_ERROR.into())
            .into()
    }
}

fn record_funnel(worker: &Worker, event: &'static str, flow: &FlowContext, detail: Option<&str>) {
    let Some(sink) = &worker.observation else {
        return;
    };
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    sink.record_funnel(FunnelEvent::new(
        event,
        flow,
        worker.runtime.config().node_mode,
        u64::try_from(timestamp.as_millis()).unwrap_or(u64::MAX),
        if event.starts_with("botfilter.background_") {
            BACKGROUND_SECONDS
        } else {
            worker.runtime.config().challenge_ttl_seconds
        },
        detail,
    ));
}

fn render_challenge(
    request: &http::Request,
    runtime: &Runtime,
    flow: Option<&FlowContext>,
) -> anyhow::Result<String> {
    let encoded = flow
        .and_then(|flow| runtime.verifier().seal_flow(flow).ok())
        .unwrap_or_default();
    crate::challenge_page::render(
        runtime
            .challenge_html
            .select(header(request, "accept-language")),
        &encoded,
    )
}

fn browser_page(
    request: &mut http::Request,
    worker: &Worker,
    host: &str,
    flow: &FlowContext,
    status: HTTPStatus,
) -> Status {
    let runtime = &worker.runtime;
    let Ok(ticket) = runtime.verifier().seal_browser_check(flow, host) else {
        return HTTPStatus::SERVICE_UNAVAILABLE.into();
    };
    let html = browser_check::render(
        runtime.browser_check_html.select(
            header(request, "accept-language"),
            runtime.config().show_api_help(host),
        ),
        &ticket,
    );
    record_funnel(worker, "botfilter.browser_check_offered", flow, None);
    respond(request, status, "text/html; charset=utf-8", html.as_bytes())
}

fn result_cookie_name(runtime: &Runtime) -> String {
    format!("{}_check", runtime.config().cookie_name)
}

fn browser_result(
    request: &http::Request,
    runtime: &Runtime,
    user_agent: &str,
    now: u64,
) -> Option<FlowContext> {
    let cookie_name = result_cookie_name(runtime);
    let token = session_cookie(request, &cookie_name)?;
    runtime
        .verifier()
        .open_browser_result(token, user_agent, now)
        .ok()
}

fn cookie_domain_attribute(request: &http::Request, shared: &str) -> String {
    let domain = crate::config::cookie_domain_for(header(request, "host").unwrap_or(""), shared);
    if domain.is_empty() {
        String::new()
    } else {
        format!("; Domain={domain}")
    }
}

fn set_browser_result_cookie(request: &mut http::Request, runtime: &Runtime, result: &str) -> bool {
    let domain = cookie_domain_attribute(request, &runtime.config().cookie_domain);
    request
        .add_header_out(
            "Set-Cookie",
            &format!(
                "{}={result}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Lax{domain}",
                result_cookie_name(runtime),
                runtime.config().challenge_ttl_seconds
            ),
        )
        .is_some()
}

/// Read a server-side map, never a request header named by the client.
fn nginx_flag(request: &mut http::Request, name: &'static [u8]) -> bool {
    let mut variable = ngx_str_t {
        len: name.len(),
        data: name.as_ptr().cast_mut(),
    };
    let key = unsafe { ngx_hash_key(variable.data, variable.len) };
    let value = unsafe { ngx_http_get_variable(request.into(), &mut variable, key) };
    let Some(value) = (unsafe { value.as_ref() }) else {
        return false;
    };
    value.not_found() == 0
        && value.len() == 1
        && !value.data.is_null()
        && unsafe { *value.data == b'1' }
}

fn denied(request: &mut http::Request) -> Status {
    respond(
        request,
        HTTPStatus::FORBIDDEN,
        "application/json",
        br#"{"error":"denied"}"#,
    )
}

fn consume_once(worker: &Worker, key: &str, now: u64) -> replay::Result {
    unsafe {
        replay::consume(
            worker.replay_zone,
            key,
            now,
            worker.runtime.config().challenge_ttl_seconds,
        )
    }
}

fn issue_challenge(
    request: &mut http::Request,
    worker: &Worker,
    user_agent: &str,
    now: u64,
) -> Status {
    let runtime = &worker.runtime;
    let query = unsafe { NgxStr::from_ngx_str(request.as_ref().args) }
        .to_str()
        .unwrap_or("");
    let Some(flow) = header(request, "x-botfilter-flow")
        .and_then(|token| runtime.verifier().open_flow(token, user_agent, now).ok())
    else {
        return denied(request);
    };
    let return_to = match redirect_query(query) {
        Ok(Some(token)) => match runtime.resolve_redirect(&token, user_agent, now) {
            Ok(grant)
                if grant
                    .flow
                    .as_ref()
                    .is_some_and(|origin| origin.id == flow.id) =>
            {
                Some(grant.destination)
            }
            _ => return denied(request),
        },
        Ok(None) => None,
        Err(_) => return HTTPStatus::BAD_REQUEST.into(),
    };
    if flow.browser_check.gate != BrowserGate::None
        && !browser_result(request, runtime, user_agent, now)
            .is_some_and(|result| result.id == flow.id)
    {
        return denied(request);
    }
    let signals = header(request, "x-botfilter-signals")
        .and_then(|value| serde_json::from_str::<BrowserCheckSignals>(value).ok());
    let Some(signals) = signals else {
        return denied(request);
    };
    let Ok(decision) = runtime.evaluate_browser_check(user_agent, &flow, &signals) else {
        return HTTPStatus::SERVICE_UNAVAILABLE.into();
    };
    let issue_key = format!("issue:{}:{}", flow.id, flow.captcha_attempt);
    if !decision.accepts_browser_check() {
        consume_once(worker, &issue_key, now);
        record_funnel(
            worker,
            "botfilter.challenge_denied",
            &flow,
            Some(&decision.reason),
        );
        return denied(request);
    }
    match unsafe { replay::available(worker.replay_zone, &issue_key, now) } {
        replay::Result::Accepted => {}
        replay::Result::Reused => return denied(request),
        replay::Result::Full => return HTTPStatus::SERVICE_UNAVAILABLE.into(),
    }
    match runtime.challenge(user_agent, now, return_to, Some(flow.clone())) {
        Ok(Some(challenge)) => {
            // Only commit issuance after the pool produced a task. A 503 is retryable.
            match consume_once(worker, &issue_key, now) {
                replay::Result::Accepted => {}
                replay::Result::Reused => return denied(request),
                replay::Result::Full => return HTTPStatus::SERVICE_UNAVAILABLE.into(),
            }
            let Ok(json) = serde_json::to_vec(&challenge) else {
                return HTTPStatus::INTERNAL_SERVER_ERROR.into();
            };
            record_funnel(worker, "botfilter.challenge_issued", &flow, None);
            respond(request, HTTPStatus::OK, "application/json", &json)
        }
        Ok(None) => {
            record_funnel(
                worker,
                "botfilter.challenge_unavailable",
                &flow,
                Some("captcha_pool_empty"),
            );
            let retry = serde_json::json!({"retry_attempts": runtime.config().captcha_retry_attempts, "retry_ms": runtime.config().captcha_retry_ms});
            respond(
                request,
                HTTPStatus::SERVICE_UNAVAILABLE,
                "application/json",
                retry.to_string().as_bytes(),
            )
        }
        Err(_) => {
            record_funnel(
                worker,
                "botfilter.challenge_unavailable",
                &flow,
                Some("challenge_error"),
            );
            HTTPStatus::SERVICE_UNAVAILABLE.into()
        }
    }
}

fn handle(request: &mut http::Request) -> Status {
    let started = Instant::now();
    let path = match request.path().to_str() {
        Ok(path) => path.to_owned(),
        Err(_) => return HTTPStatus::BAD_REQUEST.into(),
    };
    let user_agent = request
        .user_agent()
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let address = unsafe { NgxStr::from_ngx_str((*request.connection()).addr_text) };
    let Ok(ip) = address.to_str().unwrap_or("").parse::<IpAddr>() else {
        return HTTPStatus::BAD_REQUEST.into();
    };
    let method = unsafe { NgxStr::from_ngx_str(request.as_ref().method_name) }
        .to_str()
        .unwrap_or("")
        .to_owned();
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let now = elapsed.as_secs();
    let timestamp_unix_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    WORKER.with(|worker| {
        let worker = worker.borrow();
        let Some(worker) = worker.as_ref() else {
            return HTTPStatus::SERVICE_UNAVAILABLE.into();
        };
        let runtime = &worker.runtime;
        let trusted = nginx_flag(request, b"botfilter_trusted_device");
        let archive_route = nginx_flag(request, b"botfilter_archive_request");
        let host_value = header(request, "host").unwrap_or("").to_owned();
        let host = host_value.as_str();
        if !runtime.config().monitors_host(host) {
            return Status::NGX_DECLINED;
        }
        let cookie = session_cookie(request, &runtime.config().cookie_name).map(str::to_owned);
        let route = if runtime.config().enforcement_mode == EnforcementMode::Observe {
            ""
        } else {
            path.strip_prefix(&runtime.config().route_prefix)
                .filter(|tail| tail.starts_with('/'))
                .unwrap_or("")
        };
        if !route.is_empty()
            && ((runtime.ai_scope(host) && crate::ai::engine(&user_agent).is_some())
                || (runtime.social_scope(host) && crate::social::engine(&user_agent).is_some()))
        {
            return denied(request);
        }
        if runtime.config().node_mode == NodeMode::Validator && !route.is_empty() {
            return HTTPStatus::NOT_FOUND.into();
        }
        let client_hint = header(request, "sec-ch-ua");
        if !route.is_empty() && crate::fingerprint::is_headless(&user_agent, client_hint) {
            return denied(request);
        }
        match route {
            "/browser-check.js" if method == "GET" => {
                return respond(
                    request,
                    HTTPStatus::OK,
                    "application/javascript",
                    &runtime.browser_check_script,
                );
            }
            "/background" if method == "POST" => {
                return begin_json_body(
                    request,
                    runtime.config().max_verify_body_bytes,
                    Some(background::ready),
                );
            }
            "/browser-check" if method == "POST" => {
                return begin_browser_check(request, runtime.config().max_verify_body_bytes);
            }
            "/page" if method == "GET" && runtime.config().node_mode == NodeMode::Issuer => {
                let query = unsafe { NgxStr::from_ngx_str(request.as_ref().args) }
                    .to_str()
                    .unwrap_or("");
                let Ok(Some(token)) = redirect_query(query) else {
                    return HTTPStatus::BAD_REQUEST.into();
                };
                let Ok(grant) = runtime.resolve_redirect(&token, &user_agent, now) else {
                    return HTTPStatus::FORBIDDEN.into();
                };
                if grant
                    .flow
                    .as_ref()
                    .is_some_and(|flow| flow.browser_check.gate != BrowserGate::None)
                {
                    if cookie.as_deref().is_some_and(|session| {
                        runtime.verifier().valid_session(session, &user_agent, now)
                    }) {
                        if request
                            .add_header_out("Location", &grant.destination)
                            .is_none()
                        {
                            return Status::NGX_ERROR;
                        }
                        return respond(request, HTTPStatus(302), "text/plain", b"Redirecting");
                    }
                    let flow = grant.flow.as_ref().unwrap();
                    if !browser_result(request, runtime, &user_agent, now)
                        .is_some_and(|result| result.id == flow.id)
                    {
                        return browser_page(request, worker, host, flow, HTTPStatus::OK);
                    }
                    record_funnel(worker, "botfilter.challenge_offered", flow, None);
                }
                let Ok(html) = render_challenge(request, runtime, grant.flow.as_ref()) else {
                    if let Some(flow) = &grant.flow {
                        record_funnel(
                            worker,
                            "botfilter.challenge_unavailable",
                            flow,
                            Some("page_randomness"),
                        );
                    }
                    return HTTPStatus::SERVICE_UNAVAILABLE.into();
                };
                if let Some(flow) = &grant.flow {
                    record_funnel(worker, "botfilter.challenge_page_response", flow, None);
                }
                return respond(
                    request,
                    HTTPStatus::OK,
                    "text/html; charset=utf-8",
                    html.as_bytes(),
                );
            }
            "/shown" if method == "GET" => {
                let Some(flow) = header(request, "x-botfilter-ticket").and_then(|token| {
                    runtime
                        .verifier()
                        .ticket_flow(token, &user_agent, now)
                        .ok()
                        .flatten()
                }) else {
                    return denied(request);
                };
                record_funnel(worker, "botfilter.challenge_viewed", &flow, None);
                return HTTPStatus(204).into();
            }
            "/challenge" if method == "GET" => {
                return issue_challenge(request, worker, &user_agent, now);
            }
            "/verify" if method == "POST" => {
                return begin_verification(request, runtime.config().max_verify_body_bytes);
            }
            other if !other.is_empty() => return HTTPStatus::NOT_FOUND.into(),
            _ => {}
        }
        let initial = Incoming {
            ip,
            host,
            path: &path,
            method: &method,
            user_agent: &user_agent,
            http_version: "",
            client_hint,
            accept: None,
            fetch_mode: None,
            fetch_site: None,
            direct: header(request, "referer").is_none_or(str::is_empty),
            header_names: &[],
            header_names_truncated: false,
            session: cookie.as_deref(),
            now,
        };
        // Even a valid session or a policy exception must retain the crawler
        // classification for upstream analytics. It does not grant account rights.
        let crawler = runtime.identify_crawler(&initial);
        if !store_crawler(request, crawler) {
            return Status::NGX_ERROR;
        }
        // A crawler's archive request must not reach Manager (which registers
        // downloads) or redirect from Storage to a challenge on the issuer.
        let mut decision = if archive_route
            && let Some(deny) = crate::policy::crawler_archive_decision(crawler.status)
        {
            Ok(deny)
        } else if crawler.status == CrawlerStatus::Ai {
            Ok(runtime.ai_decision(&initial))
        } else if crawler.status == CrawlerStatus::Social {
            Ok(runtime.social_decision(&initial))
        } else if trusted {
            Ok(Decision {
                action: Action::Allow,
                reason: "trusted_device".into(),
                policy_evaluated: false,
            })
        } else if let Some(name) = runtime.config().service_exception(ip, host, &method, &path) {
            Ok(Decision {
                action: Action::Allow,
                reason: format!("service_{name}"),
                policy_evaluated: false,
            })
        } else if runtime.config().cors_preflight_allowed(
            host,
            &method,
            header(request, "origin"),
            header(request, "access-control-request-method"),
        ) {
            Ok(Decision {
                action: Action::Allow,
                reason: "cors_preflight".into(),
                policy_evaluated: false,
            })
        } else if let Some(decision) = runtime.precheck(&initial, crawler.status) {
            Ok(decision)
        } else {
            let maximum = runtime.config().max_fingerprint_headers;
            let mut names: Vec<&str> = request
                .headers_in_iterator()
                .filter_map(|(name, _)| name.to_str().ok())
                .take(maximum + 1)
                .collect();
            let header_names_truncated = names.len() > maximum;
            names.truncate(maximum);
            let protocol = unsafe { NgxStr::from_ngx_str(request.as_ref().http_protocol) }
                .to_str()
                .unwrap_or("");
            let incoming = Incoming {
                http_version: protocol,
                accept: header(request, "accept"),
                fetch_mode: header(request, "sec-fetch-mode"),
                fetch_site: header(request, "sec-fetch-site"),
                header_names: &names,
                header_names_truncated,
                ..initial
            };
            runtime.evaluate_policy(&incoming)
        };
        let mut flow = None;
        let mut already_checked = false;
        if runtime.config().enforcement_mode == EnforcementMode::Enforce
            && let Ok(decision) = &mut decision
            && (decision.policy_evaluated || decision.action == Action::Challenge)
            && decision.action != Action::Deny
        {
            if let Some(result) = browser_result(request, runtime, &user_agent, now)
                .filter(|flow| flow.origin_host == host)
            {
                flow = Some(result);
                already_checked = true;
                decision.action = Action::Challenge;
                decision.reason = "browser_check_escalated".into();
            }
            if let Some(check) = cookie.as_deref().and_then(|value| {
                runtime
                    .verifier()
                    .open_background(value, &user_agent, now)
                    .ok()
            }) {
                already_checked |= background::enforce(worker, &check, decision, now);
            }
        }
        // The policy decides *whether* access requires CAPTCHA. The request
        // destination only decides how to present the refusal.
        let mut gate = BrowserGate::None;
        let mut compact = false;
        if let Ok(decision) = &mut decision
            && decision.action != Action::Allow
        {
            let navigation = !matches!(crawler.status, CrawlerStatus::Social | CrawlerStatus::Ai)
                && method == "GET"
                && request.is_main()
                && runtime.interactive_path(host, &path)
                && header(request, "sec-fetch-dest")
                    .is_none_or(|dest| matches!(dest, "document" | "iframe" | "frame"))
                && header(request, "sec-fetch-mode").is_none_or(|mode| mode == "navigate");
            let validation_link = runtime.config().node_mode == NodeMode::Validator
                && !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
                && decision.action != Action::Deny;
            if !navigation && !validation_link {
                compact = true;
                decision.action = Action::Deny;
            } else if decision.action == Action::Check && navigation {
                gate = BrowserGate::Automatic;
            } else if decision.action != Action::Deny {
                decision.action = Action::Challenge;
                if !already_checked {
                    gate = BrowserGate::BeforeCaptcha;
                    if navigation {
                        decision.action = Action::Check;
                    }
                }
            }
        }
        if let Some(observation) = &worker.observation {
            observation.record(
                Observation::new(
                    ObservationContext {
                        node_mode: runtime.config().node_mode,
                        enforcement_mode: runtime.config().enforcement_mode,
                        timestamp_unix_ms,
                        duration_ns: u64::try_from(started.elapsed().as_nanos())
                            .unwrap_or(u64::MAX),
                        client_ip: ip,
                        method: &method,
                        host,
                        path: &path,
                        user_agent: &user_agent,
                    },
                    decision.as_ref().ok(),
                    runtime.config().telemetry_max_field_bytes,
                ),
                crawler,
            );
        }
        if runtime.config().enforcement_mode == EnforcementMode::Observe {
            return Status::NGX_DECLINED;
        }
        if compact {
            return denied(request);
        }
        match decision {
            Ok(decision) => {
                if matches!(decision.action, Action::Check | Action::Challenge)
                    && flow.is_none()
                    && method != "HEAD"
                {
                    let Ok(context) = runtime.browser_check_context(ip, initial.direct, gate)
                    else {
                        return HTTPStatus::SERVICE_UNAVAILABLE.into();
                    };
                    let Ok(created) = runtime.verifier().new_flow(
                        &decision.reason,
                        host,
                        &method,
                        &user_agent,
                        now,
                        context,
                    ) else {
                        return HTTPStatus::SERVICE_UNAVAILABLE.into();
                    };
                    flow = Some(created);
                }
                match decision.action {
                    Action::Allow => {
                        // A request alone (including an asset or API call) cannot
                        // mint a shared session before the browser has answered.
                        if decision.policy_evaluated
                            && crawler.status == CrawlerStatus::NotClaimed
                            && method == "GET"
                            && runtime.website_path(host, &path)
                            && request.is_main()
                            && !background::arm(request)
                        {
                            return Status::NGX_ERROR;
                        }
                        Status::NGX_DECLINED
                    }
                    Action::Check | Action::Challenge
                        if runtime.config().node_mode == NodeMode::Validator && method == "GET" =>
                    {
                        let original_uri = request.unparsed_uri().to_str().unwrap_or("");
                        if decision.action == Action::Challenge
                            && let Some(flow) = &flow
                        {
                            record_funnel(worker, "botfilter.challenge_offered", flow, None);
                        }
                        let Ok(location) =
                            runtime.redirect_location(original_uri, &user_agent, now, flow.clone())
                        else {
                            return HTTPStatus::BAD_REQUEST.into();
                        };
                        if request.add_header_out("Location", &location).is_none() {
                            return Status::NGX_ERROR;
                        }
                        respond(request, HTTPStatus(302), "text/plain", b"Redirecting")
                    }
                    Action::Check | Action::Challenge
                        if runtime.config().node_mode == NodeMode::Validator =>
                    {
                        // A redirect cannot safely replay an upload or another state-changing
                        // request. Give an integrating client a validation URL and let it
                        // explicitly repeat the original request once the session exists.
                        let original_uri = request.unparsed_uri().to_str().unwrap_or("");
                        let Ok(location) =
                            runtime.redirect_location(original_uri, &user_agent, now, flow)
                        else {
                            return HTTPStatus::BAD_REQUEST.into();
                        };
                        let body = serde_json::json!({
                            "error": "validation_required",
                            "challenge_url": location,
                        });
                        respond(
                            request,
                            HTTPStatus(428),
                            "application/json",
                            body.to_string().as_bytes(),
                        )
                    }
                    Action::Check => {
                        let Some(flow) = flow else {
                            return HTTPStatus::SERVICE_UNAVAILABLE.into();
                        };
                        browser_page(request, worker, host, &flow, HTTPStatus::FORBIDDEN)
                    }
                    Action::Challenge => {
                        if let Some(flow) = &flow {
                            record_funnel(worker, "botfilter.challenge_offered", flow, None);
                        }
                        let Ok(html) = render_challenge(request, runtime, flow.as_ref()) else {
                            if let Some(flow) = &flow {
                                record_funnel(
                                    worker,
                                    "botfilter.challenge_unavailable",
                                    flow,
                                    Some("page_randomness"),
                                );
                            }
                            return HTTPStatus::SERVICE_UNAVAILABLE.into();
                        };
                        if let Some(flow) = &flow {
                            record_funnel(worker, "botfilter.challenge_page_response", flow, None);
                        }
                        respond(
                            request,
                            HTTPStatus::FORBIDDEN,
                            "text/html; charset=utf-8",
                            html.as_bytes(),
                        )
                    }
                    Action::Deny => respond(
                        request,
                        HTTPStatus::FORBIDDEN,
                        "text/html; charset=utf-8",
                        runtime
                            .denied_html
                            .select(
                                header(request, "accept-language"),
                                runtime.config().show_api_help(host),
                            )
                            .as_bytes(),
                    ),
                }
            }
            Err(error) => {
                diagnostic(format_args!("botfilter policy error: {error:#}"));
                HTTPStatus::INTERNAL_SERVER_ERROR.into()
            }
        }
    })
}

#[derive(Deserialize)]
struct VerifyBody {
    ticket: String,
    points: Vec<caprs::Point>,
    solution: altcha::Solution,
    browser_signals: BrowserCheckSignals,
}

struct VerifyJob {
    observation: Option<ObservationSink>,
    queued_at: Instant,
    request: *mut ngx_http_request_t,
    verifier: Arc<Tokens>,
    body: VerifyBody,
    user_agent: String,
    cookie_name: String,
    cookie_domain: String,
    result: Option<anyhow::Result<String>>,
    flow: FlowContext,
}

fn begin_verification(request: &mut http::Request, maximum: usize) -> Status {
    begin_json_body(request, maximum, Some(body_ready))
}

fn begin_browser_check(request: &mut http::Request, maximum: usize) -> Status {
    begin_json_body(request, maximum, Some(browser_check_ready))
}

fn begin_json_body(
    request: &mut http::Request,
    maximum: usize,
    handler: ngx::ffi::ngx_http_client_body_handler_pt,
) -> Status {
    let length = request.as_ref().headers_in.content_length_n;
    if length <= 0 || length as u64 > maximum as u64 {
        return HTTPStatus(413).into();
    }
    if !header(request, "content-type").is_some_and(|content_type| {
        content_type
            .split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return HTTPStatus::UNSUPPORTED_MEDIA_TYPE.into();
    }
    request.as_mut().set_request_body_in_single_buf(1);
    let raw: *mut ngx_http_request_t = request.into();
    let result = unsafe { ngx_http_read_client_request_body(raw, handler) };
    if result >= 300 {
        return Status(result);
    }
    unsafe {
        ngx_http_finalize_request(raw, Status::NGX_DONE.into());
    }
    Status::NGX_DONE
}

unsafe extern "C" fn browser_check_ready(raw: *mut ngx_http_request_t) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let request = unsafe { http::Request::from_ngx_http_request(raw) };
        WORKER.with(|worker| {
            let worker = worker.borrow();
            let Some(worker) = worker.as_ref() else {
                return HTTPStatus::SERVICE_UNAVAILABLE.into();
            };
            let runtime = &worker.runtime;
            let Some(bytes) = (unsafe { read_body(raw, runtime.config().max_verify_body_bytes) })
            else {
                return HTTPStatus::BAD_REQUEST.into();
            };
            let Ok(submission) = serde_json::from_slice::<Submission>(&bytes) else {
                return HTTPStatus::BAD_REQUEST.into();
            };
            let ua = request
                .user_agent()
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let host = header(request, "host").unwrap_or("").to_owned();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |time| time.as_secs());
            let Ok(flow) =
                runtime
                    .verifier()
                    .open_browser_check(&submission.ticket, &host, &ua, now)
            else {
                return HTTPStatus::FORBIDDEN.into();
            };
            let Ok(decision) = runtime.evaluate_browser_check(&ua, &flow, &submission.signals)
            else {
                return HTTPStatus::SERVICE_UNAVAILABLE.into();
            };
            match consume_once(worker, &format!("browser-check:{}", flow.id), now) {
                replay::Result::Accepted => {}
                replay::Result::Reused => return denied(request),
                replay::Result::Full => return HTTPStatus::SERVICE_UNAVAILABLE.into(),
            }
            if !decision.accepts_browser_check() {
                record_funnel(
                    worker,
                    "botfilter.browser_check_denied",
                    &flow,
                    Some(&decision.reason),
                );
                return denied(request);
            }
            let mandatory = flow.browser_check.gate == BrowserGate::BeforeCaptcha;
            let allowed = !mandatory && decision.action == Action::Allow;
            let result = if allowed {
                runtime.session_after_browser_check(&ua, now)
            } else {
                runtime
                    .verifier()
                    .seal_browser_result(&flow, &submission.signals)
            };
            let Ok(cookie) = result else {
                return HTTPStatus::SERVICE_UNAVAILABLE.into();
            };
            let saved = if allowed {
                set_session_cookie(
                    request,
                    &runtime.config().cookie_name,
                    &runtime.config().cookie_domain,
                    &cookie,
                )
            } else {
                set_browser_result_cookie(request, runtime, &cookie)
            };
            if !saved {
                return Status::NGX_ERROR;
            }
            record_funnel(
                worker,
                if allowed {
                    "botfilter.browser_check_passed"
                } else {
                    "botfilter.browser_check_escalated"
                },
                &flow,
                Some(if mandatory {
                    "mandatory_captcha"
                } else {
                    &decision.reason
                }),
            );
            respond(
                request,
                HTTPStatus::OK,
                "application/json",
                br#"{"ok":true}"#,
            )
        })
    }));
    let status = result.unwrap_or_else(|_| HTTPStatus::INTERNAL_SERVER_ERROR.into());
    if status != Status::NGX_DONE {
        unsafe {
            ngx_http_finalize_request(raw, status.into());
        }
    }
}

unsafe fn read_body(raw: *mut ngx_http_request_t, maximum: usize) -> Option<Vec<u8>> {
    let body = unsafe { (*raw).request_body };
    if body.is_null() || unsafe { !(*body).temp_file.is_null() } {
        return None;
    }
    let mut bytes = Vec::new();
    let mut chain = unsafe { (*body).bufs };
    while !chain.is_null() {
        let buffer = unsafe { (*chain).buf };
        if buffer.is_null() {
            return None;
        }
        let start = unsafe { (*buffer).pos };
        let end = unsafe { (*buffer).last };
        if start.is_null() || end.is_null() || end < start || unsafe { (*buffer).in_file() != 0 } {
            return None;
        }
        let len = unsafe { end.offset_from(start) as usize };
        if bytes.len().saturating_add(len) > maximum {
            return None;
        }
        bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(start, len) });
        chain = unsafe { (*chain).next };
    }
    Some(bytes)
}

unsafe extern "C" fn body_ready(raw: *mut ngx_http_request_t) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        queue_verification(raw)
    }));
    if !matches!(result, Ok(true)) {
        unsafe {
            ngx_http_finalize_request(raw, Status::from(HTTPStatus::SERVICE_UNAVAILABLE).into());
        }
    }
}

/// Called only on the NGINX event thread, after the body has been read.
unsafe fn queue_verification(raw: *mut ngx_http_request_t) -> bool {
    let request = unsafe { http::Request::from_ngx_http_request(raw) };
    let user_agent = request
        .user_agent()
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    WORKER.with(|worker| {
        let worker = worker.borrow();
        let Some(worker) = worker.as_ref() else {
            return false;
        };
        let maximum = worker.runtime.config().max_verify_body_bytes;
        let Some(bytes) = (unsafe { read_body(raw, maximum) }) else {
            return false;
        };
        let Ok(body) = serde_json::from_slice::<VerifyBody>(&bytes) else {
            denied(request);
            return true;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        let verifier = worker.runtime.verifier();
        let Ok(Some(flow)) = verifier.ticket_flow(&body.ticket, &user_agent, now) else {
            denied(request);
            return true;
        };
        // Re-evaluate fresh signals in the original context before scheduling CAPTCHA work.
        let Ok(decision) =
            worker
                .runtime
                .evaluate_browser_check(&user_agent, &flow, &body.browser_signals)
        else {
            return false;
        };
        // Claim the authenticated ticket before checking any answer. Concurrent
        // submissions must never reach separate workers for the same puzzle.
        match consume_once(worker, &body.ticket, now) {
            replay::Result::Accepted => {}
            replay::Result::Reused => {
                record_funnel(
                    worker,
                    "botfilter.challenge_failed",
                    &flow,
                    Some("reused_ticket"),
                );
                respond(
                    request,
                    HTTPStatus::FORBIDDEN,
                    "application/json",
                    br#"{"ok":false}"#,
                );
                return true;
            }
            replay::Result::Full => {
                record_funnel(
                    worker,
                    "botfilter.challenge_unavailable",
                    &flow,
                    Some("replay_ledger_full"),
                );
                return false;
            }
        }
        if !decision.accepts_browser_check() {
            record_funnel(
                worker,
                "botfilter.challenge_denied",
                &flow,
                Some(&decision.reason),
            );
            denied(request);
            return true;
        }
        if body.points.is_empty() || body.points.len() > 16 {
            denied(request);
            return true;
        }
        let task = unsafe { ngx_thread_task_alloc((*raw).pool, 0) };
        if task.is_null() {
            return false;
        }
        let job = Box::new(VerifyJob {
            request: raw,
            verifier,
            body,
            user_agent,
            cookie_name: worker.runtime.config().cookie_name.clone(),
            cookie_domain: worker.runtime.config().cookie_domain.clone(),
            result: None,
            flow,
            observation: worker.observation.clone(),
            queued_at: Instant::now(),
        });
        let job = Box::into_raw(job);
        unsafe {
            (*task).ctx = job.cast();
            (*task).handler = Some(verify_in_background);
            (*task).event.data = job.cast();
            (*task).event.handler = Some(verification_done);
            (*task).event.log = (*(*raw).connection).log;
            if ngx_thread_task_post(worker.verification_pool, task) != 0 {
                drop(Box::from_raw(job));
                return false;
            }
            let main = (*raw).main;
            (*main).set_blocked((*main).blocked() + 1);
            (*raw).set_aio(1);
        }
        true
    })
}

unsafe extern "C" fn verify_in_background(data: *mut c_void, _: *mut ngx_log_t) {
    let started = Instant::now();
    let job = unsafe { &mut *data.cast::<VerifyJob>() };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    job.result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        job.verifier.verify(
            &job.body.ticket,
            &job.user_agent,
            &job.body.points,
            &job.body.solution,
            now,
        )
    }))
    .ok();
    let elapsed = started.elapsed();
    if let Some(sink) = &job.observation {
        let outcome = match &job.result {
            Some(Ok(_)) => VerificationOutcome::Accepted,
            Some(Err(_)) => VerificationOutcome::Rejected,
            None => VerificationOutcome::Error,
        };
        sink.record_verification(started.duration_since(job.queued_at), elapsed, outcome);
    }
}

unsafe extern "C" fn verification_done(event: *mut ngx_event_t) {
    let job = unsafe { Box::from_raw((*event).data.cast::<VerifyJob>()) };
    let raw = job.request;
    let record = |event, detail| {
        WORKER.with(|worker| {
            if let Some(worker) = worker.borrow().as_ref() {
                record_funnel(worker, event, &job.flow, detail);
            }
        });
    };
    unsafe {
        let main = (*raw).main;
        (*main).set_blocked((*main).blocked().saturating_sub(1));
        (*raw).set_aio(0);
        if (*raw).done() != 0 || (*main).terminated() != 0 {
            let connection = (*raw).connection;
            if let Some(handler) = (*(*connection).write).handler {
                handler((*connection).write);
            }
            return;
        }
    }
    let request = unsafe { http::Request::from_ngx_http_request(raw) };
    if let Some(Ok(session)) = job.result.as_ref() {
        if !set_session_cookie(request, &job.cookie_name, &job.cookie_domain, session) {
            record(
                "botfilter.challenge_unavailable",
                Some("session_header_error"),
            );
            unsafe {
                ngx_http_finalize_request(raw, Status::NGX_ERROR.into());
            }
            return;
        }
        record("botfilter.challenge_passed", None);
        respond(
            request,
            HTTPStatus::OK,
            "application/json",
            br#"{"ok":true}"#,
        );
    } else {
        record("botfilter.challenge_failed", Some("verification_rejected"));
        let retry = job
            .result
            .as_ref()
            .and_then(|r| r.as_ref().err())
            .filter(|err| err.is::<crate::token::IncorrectSelection>())
            .and_then(|_| job.flow.next_attempt())
            .and_then(|next| job.verifier.seal_flow(&next).ok());
        let body = serde_json::json!({"ok":false,"retry_flow":retry});
        respond(
            request,
            HTTPStatus::FORBIDDEN,
            "application/json",
            body.to_string().as_bytes(),
        );
    }
}

fn redirect_query(query: &str) -> Result<Option<String>, ()> {
    if query.len() > 16384 {
        return Err(());
    }
    let mut result = None;
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if name == "return_token" {
            if result.is_some() || value.is_empty() || value.len() > 16384 {
                return Err(());
            }
            result = Some(value.into_owned());
        }
    }
    Ok(result)
}

fn set_session_cookie(
    request: &mut http::Request,
    name: &str,
    domain: &str,
    session: &str,
) -> bool {
    let domain = cookie_domain_attribute(request, domain);
    request
        .add_header_out(
            "Set-Cookie",
            &format!("{name}={session}; Path=/; Secure; HttpOnly; SameSite=Lax{domain}"),
        )
        .is_some()
}

fn header<'a>(request: &'a http::Request, name: &str) -> Option<&'a str> {
    request.headers_in_iterator().find_map(|(key, value)| {
        if key.to_str().ok()?.eq_ignore_ascii_case(name) {
            value.to_str().ok()
        } else {
            None
        }
    })
}

fn session_cookie<'a>(request: &'a http::Request, expected: &str) -> Option<&'a str> {
    let mut found = None;
    for (name, value) in request.headers_in_iterator() {
        if !name.to_str().ok()?.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for part in value.to_str().ok()?.split(';') {
            let Some((name, value)) = part.trim().split_once('=') else {
                continue;
            };
            if name == expected {
                if found.is_some_and(|prior| prior != value) {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

fn respond(
    request: &mut http::Request,
    status: HTTPStatus,
    content_type: &str,
    body: &[u8],
) -> Status {
    if content_type.starts_with("text/html") && body.len() > crate::pages::HTML_BUDGET {
        return HTTPStatus::SERVICE_UNAVAILABLE.into();
    }
    request.set_status(status);
    request.set_content_length_n(body.len());
    let pool = request.pool();
    request.as_mut().headers_out.content_type =
        unsafe { ngx_str_t::from_str(pool.as_ptr(), content_type) };
    if request
        .add_header_out("Cache-Control", "no-store")
        .is_none()
    {
        return Status::NGX_ERROR;
    }
    let header_status = request.send_header();
    if header_status == Status::NGX_ERROR || request.header_only() {
        unsafe { ngx_http_finalize_request(request.into(), header_status.into()) };
        return Status::NGX_DONE;
    }
    let Some(mut buf) = pool.create_buffer(body.len()) else {
        return Status::NGX_ERROR;
    };
    unsafe {
        let raw = buf.as_ngx_buf_mut();
        ptr::copy_nonoverlapping(body.as_ptr(), (*raw).pos, body.len());
        (*raw).last = (*raw).pos.add(body.len());
        (*raw).set_last_buf(1);
        let mut chain = ngx::ffi::ngx_chain_t {
            buf: raw,
            next: ptr::null_mut(),
        };
        let result = request.output_filter(&mut chain);
        ngx_http_finalize_request(request.into(), result.into());
    }
    Status::NGX_DONE
}
