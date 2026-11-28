use std::cell::{Cell, RefCell};
use std::rc::Rc;

use worker::{durable_object, DurableObject, Env, Method, Request, Response, Result, State, Storage};

use crate::config::constants::pry_ip_key;
use crate::config::env::{resolve_env, EnvLookup};
use crate::routes::gateway::{home_route, relay_route};
use crate::routes::health::health_route;
use crate::routes::session::session_route;
use crate::routes::subscription::subscription_route;
use crate::routes::websocket::{lane_route, tunnel_ws_route};
use crate::services::relay::load_relay_ip_from_storage;
use crate::telegram::gateway::LeaseMap;

pub struct WorkerEnvAdapter<'a>(pub &'a Env);

impl EnvLookup for WorkerEnvAdapter<'_> {
    fn get_var(&self, name: &str) -> Option<String> {
        self.0
            .var(name)
            .ok()
            .map(|v| v.to_string())
            .or_else(|| self.0.secret(name).ok().map(|s| s.to_string()))
    }
}

#[derive(Clone)]
pub struct RuntimeState {
    pub relay_ip: Rc<RefCell<Option<String>>>,
    pub leases: Rc<RefCell<LeaseMap>>,
}

impl RuntimeState {
    pub fn new() -> Self {
        Self {
            relay_ip: Rc::new(RefCell::new(None)),
            leases: Rc::new(RefCell::new(LeaseMap::new())),
        }
    }
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn handle_app_request(
    req: Request,
    env: &Env,
    mut storage: Option<Storage>,
    runtime: &RuntimeState,
) -> Result<Response> {
    let url = req.url()?;
    let pathname = url.path();

    let is_ws_upgrade = req
        .headers()
        .get("Upgrade")
        .ok()
        .flatten()
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    let relay_prefix = format!("/{}=", pry_ip_key());
    if pathname.starts_with(&relay_prefix) && !is_ws_upgrade {
        if let Some((resp, updated)) = relay_route(storage.as_mut(), pathname).await? {
            *runtime.relay_ip.borrow_mut() = updated;
            return Ok(resp);
        }
    }

    if pathname == "/health" {
        return health_route();
    }

    let env_adapter = WorkerEnvAdapter(env);
    let persisted_relay = runtime.relay_ip.borrow().clone();
    let config = resolve_env(&env_adapter, persisted_relay.as_deref());

    if pathname == "/api/v1/session" {
        return session_route(req, &config, &runtime.leases).await;
    }

    if pathname == "/api/v1/ws" {
        return lane_route(&req, &url, &config, runtime.leases.clone());
    }

    if is_ws_upgrade {
        return tunnel_ws_route(&req, &url, &config);
    }

    if req.method() == Method::Get {
        if pathname == "/" {
            return home_route(&req, &url, &config);
        }

        let sub_needle = format!("/{}", config.sub_path.to_ascii_lowercase());
        if pathname.to_ascii_lowercase().contains(&sub_needle) {
            return subscription_route(&env_adapter, &url, &config);
        }
    }

    Response::error("Not Found", 404)
}

#[durable_object]
pub struct WorkerDO {
    state: State,
    env: Env,
    runtime: RuntimeState,
    initialized: Rc<Cell<bool>>,
}

impl DurableObject for WorkerDO {
    fn new(state: State, env: Env) -> Self {
        let runtime = RuntimeState::new();
        let initialized = Rc::new(Cell::new(false));

        let relay_slot = runtime.relay_ip.clone();
        let init_flag = initialized.clone();
        let storage = state.storage();
        let _ = state.block_concurrency_while(async move {
            let loaded = load_relay_ip_from_storage(&storage).await;
            *relay_slot.borrow_mut() = loaded;
            init_flag.set(true);
            Ok(())
        });

        Self {
            state,
            env,
            runtime,
            initialized,
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        if !self.initialized.get() {
            let loaded = load_relay_ip_from_storage(&self.state.storage()).await;
            *self.runtime.relay_ip.borrow_mut() = loaded;
            self.initialized.set(true);
        }
        handle_app_request(req, &self.env, Some(self.state.storage()), &self.runtime).await
    }
}
