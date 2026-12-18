//! ABI §2.2 deterministic route and HTTP method mapping.

use crate::error::ErrorCode;

/// HTTP request method for route resolution.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
    Options,
    Other(String),
}

/// All 19 ABI 1.0.0 control methods (§2.2, §§3–7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlMethod {
    KernelPing,
    KernelInspect,
    ContentInspect,
    ContentList,
    ContentProbe,
    ContentCommit,
    SessionStart,
    SessionInspect,
    SessionList,
    SessionStop,
    SessionKill,
    SessionRequest,
    SessionNotify,
    SessionReadLogs,
    TrustInspect,
    TrustInstall,
    TrustEvaluate,
    TrustApply,
    TrustList,
}

impl ControlMethod {
    pub const ALL: [ControlMethod; 19] = [
        ControlMethod::KernelPing,
        ControlMethod::KernelInspect,
        ControlMethod::ContentInspect,
        ControlMethod::ContentList,
        ControlMethod::ContentProbe,
        ControlMethod::ContentCommit,
        ControlMethod::SessionStart,
        ControlMethod::SessionInspect,
        ControlMethod::SessionList,
        ControlMethod::SessionStop,
        ControlMethod::SessionKill,
        ControlMethod::SessionRequest,
        ControlMethod::SessionNotify,
        ControlMethod::SessionReadLogs,
        ControlMethod::TrustInspect,
        ControlMethod::TrustInstall,
        ControlMethod::TrustEvaluate,
        ControlMethod::TrustApply,
        ControlMethod::TrustList,
    ];

    /// Canonical `domain.action` method name.
    pub fn method_name(&self) -> &'static str {
        match self {
            ControlMethod::KernelPing => "kernel.ping",
            ControlMethod::KernelInspect => "kernel.inspect",
            ControlMethod::ContentInspect => "content.inspect",
            ControlMethod::ContentList => "content.list",
            ControlMethod::ContentProbe => "content.probe",
            ControlMethod::ContentCommit => "content.commit",
            ControlMethod::SessionStart => "session.start",
            ControlMethod::SessionInspect => "session.inspect",
            ControlMethod::SessionList => "session.list",
            ControlMethod::SessionStop => "session.stop",
            ControlMethod::SessionKill => "session.kill",
            ControlMethod::SessionRequest => "session.request",
            ControlMethod::SessionNotify => "session.notify",
            ControlMethod::SessionReadLogs => "session.readLogs",
            ControlMethod::TrustInspect => "trust.inspect",
            ControlMethod::TrustInstall => "trust.install",
            ControlMethod::TrustEvaluate => "trust.evaluate",
            ControlMethod::TrustApply => "trust.apply",
            ControlMethod::TrustList => "trust.list",
        }
    }

    /// Canonical origin-form HTTP path `/v1/<domain>/<action>`.
    pub fn path(&self) -> &'static str {
        match self {
            ControlMethod::KernelPing => "/v1/kernel/ping",
            ControlMethod::KernelInspect => "/v1/kernel/inspect",
            ControlMethod::ContentInspect => "/v1/content/inspect",
            ControlMethod::ContentList => "/v1/content/list",
            ControlMethod::ContentProbe => "/v1/content/probe",
            ControlMethod::ContentCommit => "/v1/content/commit",
            ControlMethod::SessionStart => "/v1/session/start",
            ControlMethod::SessionInspect => "/v1/session/inspect",
            ControlMethod::SessionList => "/v1/session/list",
            ControlMethod::SessionStop => "/v1/session/stop",
            ControlMethod::SessionKill => "/v1/session/kill",
            ControlMethod::SessionRequest => "/v1/session/request",
            ControlMethod::SessionNotify => "/v1/session/notify",
            ControlMethod::SessionReadLogs => "/v1/session/readLogs",
            ControlMethod::TrustInspect => "/v1/trust/inspect",
            ControlMethod::TrustInstall => "/v1/trust/install",
            ControlMethod::TrustEvaluate => "/v1/trust/evaluate",
            ControlMethod::TrustApply => "/v1/trust/apply",
            ControlMethod::TrustList => "/v1/trust/list",
        }
    }
}

/// Matched ABI route (19 control + 4 data + 1 event = 24 method-route pairs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    Control(ControlMethod),
    ContentFileUpload,
    ContentFileDownload,
    ContentCarUpload,
    ContentCarDownload,
    Events,
}

impl Route {
    /// Expected request `Content-Type` (or `None` for bodyless GET routes).
    pub fn request_content_type(&self) -> Option<&'static str> {
        match self {
            Route::Control(_) => Some(crate::MEDIA_TYPE_JSON),
            Route::ContentFileUpload => Some(crate::MEDIA_TYPE_OCTET_STREAM),
            Route::ContentCarUpload => Some(crate::MEDIA_TYPE_CAR_V1),
            Route::ContentFileDownload | Route::ContentCarDownload | Route::Events => None,
        }
    }

    /// Canonical success response `Content-Type`.
    pub fn response_content_type(&self) -> &'static str {
        match self {
            Route::Control(_) | Route::ContentFileUpload | Route::ContentCarUpload => {
                crate::MEDIA_TYPE_JSON
            }
            Route::ContentFileDownload => crate::MEDIA_TYPE_OCTET_STREAM,
            Route::ContentCarDownload => crate::MEDIA_TYPE_CAR_V1,
            Route::Events => crate::MEDIA_TYPE_SSE,
        }
    }

    /// Whether this route requires query parameters (`GET` data & event routes).
    pub fn requires_query(&self) -> bool {
        matches!(
            self,
            Route::ContentFileDownload | Route::ContentCarDownload | Route::Events
        )
    }

    /// Whether this route forbids query parameters (all control & `POST` data routes).
    pub fn forbids_query(&self) -> bool {
        !self.requires_query()
    }
}

/// Route resolution failure (404 or 405 with `Allow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    UnknownRoute,
    WrongMethod { allow: &'static str },
}

impl RouteError {
    pub fn error_code(&self) -> ErrorCode {
        match self {
            RouteError::UnknownRoute => ErrorCode::ProtocolUnknownRoute,
            RouteError::WrongMethod { .. } => ErrorCode::ProtocolWrongMethod,
        }
    }

    pub fn http_status(&self) -> u16 {
        self.error_code().http_status()
    }

    pub fn allow_header(&self) -> Option<&'static str> {
        match self {
            RouteError::UnknownRoute => None,
            RouteError::WrongMethod { allow } => Some(allow),
        }
    }
}

/// Resolve an HTTP method and case-sensitive origin-form path (without query string) to an ABI route.
pub fn resolve_route(method: &HttpMethod, path: &str) -> Result<Route, RouteError> {
    let control = match path {
        "/v1/kernel/ping" => Some(ControlMethod::KernelPing),
        "/v1/kernel/inspect" => Some(ControlMethod::KernelInspect),
        "/v1/content/inspect" => Some(ControlMethod::ContentInspect),
        "/v1/content/list" => Some(ControlMethod::ContentList),
        "/v1/content/probe" => Some(ControlMethod::ContentProbe),
        "/v1/content/commit" => Some(ControlMethod::ContentCommit),
        "/v1/session/start" => Some(ControlMethod::SessionStart),
        "/v1/session/inspect" => Some(ControlMethod::SessionInspect),
        "/v1/session/list" => Some(ControlMethod::SessionList),
        "/v1/session/stop" => Some(ControlMethod::SessionStop),
        "/v1/session/kill" => Some(ControlMethod::SessionKill),
        "/v1/session/request" => Some(ControlMethod::SessionRequest),
        "/v1/session/notify" => Some(ControlMethod::SessionNotify),
        "/v1/session/readLogs" => Some(ControlMethod::SessionReadLogs),
        "/v1/trust/inspect" => Some(ControlMethod::TrustInspect),
        "/v1/trust/install" => Some(ControlMethod::TrustInstall),
        "/v1/trust/evaluate" => Some(ControlMethod::TrustEvaluate),
        "/v1/trust/apply" => Some(ControlMethod::TrustApply),
        "/v1/trust/list" => Some(ControlMethod::TrustList),
        _ => None,
    };

    if let Some(ctrl) = control {
        return match method {
            HttpMethod::Post => Ok(Route::Control(ctrl)),
            _ => Err(RouteError::WrongMethod { allow: "POST" }),
        };
    }

    match path {
        "/v1/content/file" => match method {
            HttpMethod::Get => Ok(Route::ContentFileDownload),
            HttpMethod::Post => Ok(Route::ContentFileUpload),
            _ => Err(RouteError::WrongMethod { allow: "GET, POST" }),
        },
        "/v1/content/car" => match method {
            HttpMethod::Get => Ok(Route::ContentCarDownload),
            HttpMethod::Post => Ok(Route::ContentCarUpload),
            _ => Err(RouteError::WrongMethod { allow: "GET, POST" }),
        },
        "/v1/events" => match method {
            HttpMethod::Get => Ok(Route::Events),
            _ => Err(RouteError::WrongMethod { allow: "GET" }),
        },
        _ => Err(RouteError::UnknownRoute),
    }
}
