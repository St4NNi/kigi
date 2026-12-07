//! Shared integration test harness: an in-memory database, a fixed clock,
//! the real secret store, audit sink and PQ security manager, and simple
//! fakes for the catalog, quota gate, tool hub and inference pipeline.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::stream;
use kigi::auth::principal::{AuthVia, KeyScope, PolicySnapshot, Principal, UserRole, UserStatus};
use kigi::clock::{Clock, FixedClock};
use kigi::config::{Config, ProviderKind};
use kigi::crypto::{MasterKey, PasswordHasher, Sealer, pq::build_pq_client_tls_config_with_roots};
use kigi::db::{Db, DbAuditSink, DbPqSecurity, DbSecretStore};
use kigi::error::AppError;
use kigi::ids::{ApiKeyId, BackendId, ModelId, PolicyId, RouteId, UsageEventId, UserId};
use kigi::llm::{
    ChatEvent, ChatRequest, CompleteRequest, Dialect, EmbedRequest, EmbedResponse, FinishReason,
    ModelKind, StreamFrame, Usage,
};
use kigi::net::{HttpClientFactory, NetGuard};
use kigi::providers::ProviderFactory;
use kigi::state::{
    AdmissionPermit, AppState, CallContext, CatalogModel, Inference, InferenceContext,
    InferenceStream, ModelCatalog, ModelPricing, QuotaGate, ReservationRequest, RouteTarget,
    RoutedEmbedding, RoutedStream, SettledUsage, TokenCount, ToolDescriptor, ToolHub,
    ToolInvocation, ToolOutput, UsageGuard, UsageOutcome,
};

/// Start time of every test clock: 2026-01-01T00:00:00Z.
pub const T0: i64 = 1_767_225_600;

pub fn default_policy() -> PolicySnapshot {
    PolicySnapshot {
        id: PolicyId::from(kigi::ids::DEFAULT_POLICY_ID),
        name: "default".into(),
        model_patterns: vec!["*".into()],
        max_api_keys: 10,
        api_key_max_ttl_secs: None,
        rpm_limit: Some(120),
        tpm_limit: None,
        max_concurrency: Some(8),
        max_output_tokens: None,
        daily_budget_nusd: None,
        monthly_budget_nusd: None,
        mcp_enabled: true,
    }
}

pub fn principal(role: UserRole, via: AuthVia) -> Arc<Principal> {
    Arc::new(Principal {
        user_id: UserId::from("user-1"),
        login: "alice".into(),
        display_name: "Alice".into(),
        role,
        status: UserStatus::Active,
        policy: Arc::new(default_policy()),
        via,
    })
}

pub fn session_principal(role: UserRole) -> Arc<Principal> {
    principal(
        role,
        AuthVia::Session {
            session_hash: [1u8; 32],
            csrf_token: "test-csrf".into(),
        },
    )
}

pub fn api_key_principal(scopes: &[KeyScope]) -> Arc<Principal> {
    principal(
        UserRole::User,
        AuthVia::ApiKey {
            key_id: ApiKeyId::from("key-1"),
            scopes: scopes.iter().copied().collect::<BTreeSet<_>>(),
            model_patterns: Vec::new(),
            mcp_servers: Vec::new(),
        },
    )
}

pub fn chat_model(name: &str) -> CatalogModel {
    CatalogModel {
        id: ModelId::from(format!("model-{name}")),
        name: name.to_owned(),
        display_name: name.to_owned(),
        description: String::new(),
        kind: ModelKind::Chat,
        capabilities: Vec::new(),
        context_window: Some(8192),
        max_output_tokens: Some(4096),
        is_local: true,
        loaded: true,
        available: true,
        pricing: ModelPricing::free(),
    }
}

pub fn route_target(model: &CatalogModel) -> RouteTarget {
    RouteTarget {
        model_id: model.id.clone(),
        route_id: RouteId::from("route-1"),
        backend_id: BackendId::from("backend-1"),
        backend_name: "fake".into(),
        provider_kind: ProviderKind::OpenaiCompat,
        dialect: Dialect::OpenAi,
        upstream_model: model.name.clone(),
        is_local: true,
    }
}

/// Frames for a short successful completion of `text`.
pub fn text_frames(text: &str) -> Vec<StreamFrame> {
    vec![
        StreamFrame::event(ChatEvent::Start {
            id: "chatcmpl-test".into(),
            model: "fake".into(),
            created: Some(T0),
        }),
        StreamFrame::event(ChatEvent::TextDelta {
            text: text.to_owned(),
        }),
        StreamFrame::events(vec![
            ChatEvent::Usage(Usage {
                input_tokens: 10,
                output_tokens: 5,
                ..Usage::default()
            }),
            ChatEvent::Finish {
                reason: FinishReason::Stop,
            },
        ]),
    ]
}

/// Catalog with a fixed model list that streams scripted frames.
pub struct FakeCatalog {
    pub models: Mutex<Vec<CatalogModel>>,
    pub frames: Mutex<Vec<StreamFrame>>,
}

impl FakeCatalog {
    pub fn new(models: Vec<CatalogModel>) -> Self {
        Self {
            models: Mutex::new(models),
            frames: Mutex::new(text_frames("hello")),
        }
    }

    fn scripted(&self) -> Vec<StreamFrame> {
        self.frames.lock().map(|f| f.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl ModelCatalog for FakeCatalog {
    async fn list_models(&self, principal: &Principal) -> Result<Vec<CatalogModel>, AppError> {
        let models = self
            .models
            .lock()
            .map_err(|_| AppError::internal("poisoned"))?;
        Ok(models
            .iter()
            .filter(|m| principal.can_use_model(&m.name))
            .cloned()
            .collect())
    }

    async fn resolve(
        &self,
        principal: &Principal,
        model: &str,
        kind: ModelKind,
    ) -> Result<CatalogModel, AppError> {
        self.list_models(principal)
            .await?
            .into_iter()
            .find(|m| m.name == model && m.kind == kind)
            .ok_or_else(|| AppError::not_found(format!("model {model}")))
    }

    async fn open_chat(
        &self,
        model: &CatalogModel,
        _: ChatRequest,
        _: &CallContext,
    ) -> Result<RoutedStream, AppError> {
        Ok(RoutedStream {
            stream: Box::pin(stream::iter(self.scripted().into_iter().map(Ok))),
            target: route_target(model),
            passthrough: false,
            attempts: 1,
        })
    }

    async fn open_complete(
        &self,
        model: &CatalogModel,
        _: CompleteRequest,
        _: &CallContext,
    ) -> Result<RoutedStream, AppError> {
        Ok(RoutedStream {
            stream: Box::pin(stream::iter(self.scripted().into_iter().map(Ok))),
            target: route_target(model),
            passthrough: false,
            attempts: 1,
        })
    }

    async fn embed(
        &self,
        model: &CatalogModel,
        request: EmbedRequest,
        _: &CallContext,
    ) -> Result<RoutedEmbedding, AppError> {
        let data = (0..request.input.len())
            .map(|i| kigi::llm::Embedding {
                index: u32::try_from(i).unwrap_or(u32::MAX),
                vector: vec![0.0, 1.0],
            })
            .collect();
        Ok(RoutedEmbedding {
            response: EmbedResponse {
                model: model.name.clone(),
                data,
                usage: Usage::default(),
            },
            target: route_target(model),
        })
    }

    async fn count_tokens(
        &self,
        _: &CatalogModel,
        _: ChatRequest,
        _: &CallContext,
    ) -> Result<Option<u64>, AppError> {
        Ok(None)
    }

    async fn reload(&self) -> Result<(), AppError> {
        Ok(())
    }
}

/// Admits everything; records settlements.
#[derive(Default)]
pub struct FakeQuota {
    pub settled: Arc<Mutex<Vec<UsageOutcome>>>,
}

pub struct FakeGuard {
    id: UsageEventId,
    settled: Arc<Mutex<Vec<UsageOutcome>>>,
}

#[async_trait]
impl UsageGuard for FakeGuard {
    fn usage_event_id(&self) -> &UsageEventId {
        &self.id
    }

    fn reserved_nusd(&self) -> i64 {
        0
    }

    async fn settle(self: Box<Self>, outcome: UsageOutcome) -> Result<SettledUsage, AppError> {
        let settled = SettledUsage {
            usage_event_id: self.id.clone(),
            status: outcome.status,
            cost_nusd: 0,
            usage: outcome.usage,
        };
        self.settled
            .lock()
            .map_err(|_| AppError::internal("poisoned"))?
            .push(outcome);
        Ok(settled)
    }
}

#[async_trait]
impl QuotaGate for FakeQuota {
    async fn admit(&self, _: &Principal, _: Option<IpAddr>) -> Result<AdmissionPermit, AppError> {
        Ok(AdmissionPermit::none())
    }

    async fn check_ip(&self, _: IpAddr) -> Result<(), AppError> {
        Ok(())
    }

    async fn reserve(&self, _: ReservationRequest) -> Result<Box<dyn UsageGuard>, AppError> {
        Ok(Box::new(FakeGuard {
            id: UsageEventId::new_v7(),
            settled: self.settled.clone(),
        }))
    }
}

/// Lists fixed tools; every call echoes its name.
#[derive(Default)]
pub struct FakeTools {
    pub tools: Vec<ToolDescriptor>,
}

#[async_trait]
impl ToolHub for FakeTools {
    async fn list_tools(&self, _: &Principal) -> Result<Vec<ToolDescriptor>, AppError> {
        Ok(self.tools.clone())
    }

    async fn call_tool(
        &self,
        _: &Principal,
        invocation: ToolInvocation,
    ) -> Result<ToolOutput, AppError> {
        Ok(ToolOutput::text(
            format!("called {}", invocation.qualified_name),
            false,
        ))
    }
}

/// Resolves through the catalog and streams its frames, without quota.
pub struct FakeInference {
    pub catalog: Arc<FakeCatalog>,
}

impl FakeInference {
    fn ctx(ctx: &InferenceContext) -> CallContext {
        CallContext {
            request_id: ctx.request_id.clone(),
            client_dialect: ctx.client_dialect,
            allow_passthrough: false,
        }
    }
}

#[async_trait]
impl Inference for FakeInference {
    async fn chat(
        &self,
        ctx: InferenceContext,
        request: ChatRequest,
    ) -> Result<InferenceStream, AppError> {
        let model = self
            .catalog
            .resolve(&ctx.principal, &request.model, ModelKind::Chat)
            .await?;
        let routed = self
            .catalog
            .open_chat(&model, request, &Self::ctx(&ctx))
            .await?;
        Ok(InferenceStream {
            stream: routed.stream,
            model: model.name,
            target: routed.target,
            passthrough: false,
        })
    }

    async fn complete(
        &self,
        ctx: InferenceContext,
        request: CompleteRequest,
    ) -> Result<InferenceStream, AppError> {
        let model = self
            .catalog
            .resolve(&ctx.principal, &request.model, ModelKind::Chat)
            .await?;
        let routed = self
            .catalog
            .open_complete(&model, request, &Self::ctx(&ctx))
            .await?;
        Ok(InferenceStream {
            stream: routed.stream,
            model: model.name,
            target: routed.target,
            passthrough: false,
        })
    }

    async fn embed(
        &self,
        ctx: InferenceContext,
        request: EmbedRequest,
    ) -> Result<EmbedResponse, AppError> {
        let model = self
            .catalog
            .resolve(&ctx.principal, &request.model, ModelKind::Embedding)
            .await?;
        Ok(self
            .catalog
            .embed(&model, request, &Self::ctx(&ctx))
            .await?
            .response)
    }

    async fn count_tokens(
        &self,
        _: InferenceContext,
        request: ChatRequest,
    ) -> Result<TokenCount, AppError> {
        let chars: usize = request
            .messages
            .iter()
            .map(|m| m.text_content().len())
            .sum();
        Ok(TokenCount {
            input_tokens: u64::try_from(chars.div_ceil(4)).unwrap_or(u64::MAX),
            estimated: true,
        })
    }
}

/// Everything a slice test needs, with real stage 0 services.
pub struct TestContext {
    pub state: AppState,
    pub db: Db,
    pub clock: Arc<FixedClock>,
    pub secrets: Arc<DbSecretStore>,
    pub audit: Arc<DbAuditSink>,
    pub catalog: Arc<FakeCatalog>,
    pub quota: Arc<FakeQuota>,
    pub tools: Arc<FakeTools>,
}

impl TestContext {
    pub async fn new() -> Self {
        Self::with_config(Config::default()).await
    }

    pub async fn with_config(config: Config) -> Self {
        let db = Db::in_memory_for_tests().await.expect("in-memory db");
        let clock = Arc::new(FixedClock::new(T0));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let keys = Arc::new(
            MasterKey::from_bytes([42u8; 32])
                .key_ring()
                .expect("key ring"),
        );
        let secrets = Arc::new(
            DbSecretStore::open(db.clone(), &keys, &config.crypto, dyn_clock.clone())
                .await
                .expect("secret store"),
        );
        let audit = Arc::new(
            DbAuditSink::open(db.clone(), &keys, &config.crypto, dyn_clock.clone())
                .await
                .expect("audit sink"),
        );
        let pq = Arc::new(DbPqSecurity::new(
            secrets.clone(),
            audit.clone(),
            config.tls.clone(),
        ));
        let tls =
            build_pq_client_tls_config_with_roots(&config.tls, rustls::RootCertStore::empty())
                .expect("tls config");
        let http = HttpClientFactory::new(
            Arc::new(NetGuard::new(vec![config.server.listen])),
            Arc::new(tls),
        );
        let catalog = Arc::new(FakeCatalog::new(vec![chat_model("test-model")]));
        let quota = Arc::new(FakeQuota::default());
        let tools = Arc::new(FakeTools::default());
        let state = AppState {
            config: Arc::new(config),
            clock: dyn_clock,
            db: db.clone(),
            cookie_sealer: Sealer::new(keys.oidc_cookie.expose()),
            keys,
            passwords: PasswordHasher::with_params(1024, 1, 1).expect("password hasher"),
            providers: ProviderFactory::new(http.clone()),
            http,
            secrets: secrets.clone(),
            audit: audit.clone(),
            pq,
            catalog: catalog.clone(),
            quota: quota.clone(),
            inference: Arc::new(FakeInference {
                catalog: catalog.clone(),
            }),
            tools: tools.clone(),
            started_at: T0,
        };
        Self {
            state,
            db,
            clock,
            secrets,
            audit,
            catalog,
            quota,
            tools,
        }
    }
}
