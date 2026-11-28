use worker::{Headers, Response, Result};

pub fn health_route() -> Result<Response> {
    let headers = Headers::new();
    headers.set("Content-Type", "application/json; charset=utf-8")?;
    Ok(Response::ok(r#"{"ok":true}"#)?.with_headers(headers))
}
