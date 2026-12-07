//! `/api/portal/conversations/*` including streaming messages and approvals.
//! Owned by the inference pipeline and Lite Chat workstream.

use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};

use crate::api::dto::chat::{
    ApprovalRequest, ChatMessageDto, ConversationDetail, ConversationEnvelope, ConversationList,
    CreateConversationRequest, ListConversationsQuery, SendMessageRequest,
    UpdateConversationRequest,
};
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireSession};
use crate::api::v1::chat::sse_response;
use crate::chat::service::{ChatCaller, ChatService, EventStream};
use crate::dialect::sse::keepalive_frame;
use crate::error::AppError;
use crate::ids::{ConversationId, MessageId};
use crate::state::AppState;

/// A comment frame keeps proxies from closing a quiet stream (long tool calls).
const KEEPALIVE: Duration = Duration::from_secs(15);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/portal/conversations",
            get(list_conversations).post(create_conversation),
        )
        .route(
            "/api/portal/conversations/{id}",
            get(get_conversation)
                .patch(update_conversation)
                .delete(delete_conversation),
        )
        .route(
            "/api/portal/conversations/{id}/messages",
            post(send_message),
        )
        .route(
            "/api/portal/conversations/{id}/approvals/{message_id}",
            post(resolve_approval),
        )
}

fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(value)| value)
        .map_err(|rejection| ApiError::portal(AppError::bad_request(rejection.body_text())))
}

fn event_stream(mut events: EventStream) -> Response {
    let frames = async_stream::stream! {
        loop {
            match tokio::time::timeout(KEEPALIVE, events.recv()).await {
                Ok(Some(event)) => yield event.encode(),
                Ok(None) => break,
                Err(_) => yield keepalive_frame(),
            }
        }
    };
    sse_response(frames)
}

async fn list_conversations(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    query: Result<Query<ListConversationsQuery>, QueryRejection>,
) -> Result<Json<ConversationList>, ApiError> {
    let Query(query) = query
        .map_err(|rejection| ApiError::portal(AppError::bad_request(rejection.body_text())))?;
    let conversations = ChatService::new(state)
        .list(&principal, query.archived)
        .await?;
    Ok(Json(ConversationList {
        conversations: conversations.into_iter().map(Into::into).collect(),
    }))
}

async fn create_conversation(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    body: Result<Json<CreateConversationRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ConversationEnvelope>), ApiError> {
    let request = json_body(body)?;
    let conversation = ChatService::new(state)
        .create(&principal, request.into())
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ConversationEnvelope {
            conversation: conversation.into(),
        }),
    ))
}

async fn get_conversation(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    Path(id): Path<ConversationId>,
) -> Result<Json<ConversationDetail>, ApiError> {
    let (conversation, messages) = ChatService::new(state).get(&principal, &id).await?;
    Ok(Json(ConversationDetail {
        conversation: conversation.into(),
        messages: messages.into_iter().map(ChatMessageDto::from).collect(),
    }))
}

async fn update_conversation(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    Path(id): Path<ConversationId>,
    body: Result<Json<UpdateConversationRequest>, JsonRejection>,
) -> Result<Json<ConversationEnvelope>, ApiError> {
    let patch = json_body(body)?.into();
    let conversation = ChatService::new(state)
        .update(&principal, &id, patch)
        .await?;
    Ok(Json(ConversationEnvelope {
        conversation: conversation.into(),
    }))
}

async fn delete_conversation(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    Path(id): Path<ConversationId>,
) -> Result<StatusCode, ApiError> {
    ChatService::new(state).delete(&principal, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn send_message(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    context: RequestContext,
    Path(id): Path<ConversationId>,
    body: Result<Json<SendMessageRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let request = json_body(body)?;
    let caller = ChatCaller {
        principal,
        request_id: context.request_id,
        client_ip: context.client_ip,
    };
    let events = ChatService::new(state)
        .send_message(caller, &id, request.into())
        .await?;
    Ok(event_stream(events))
}

async fn resolve_approval(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    context: RequestContext,
    Path((id, message_id)): Path<(ConversationId, MessageId)>,
    body: Result<Json<ApprovalRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let request = json_body(body)?;
    let caller = ChatCaller {
        principal,
        request_id: context.request_id,
        client_ip: context.client_ip,
    };
    let events = ChatService::new(state)
        .resolve_approval(caller, &id, &message_id, request.approved)
        .await?;
    Ok(event_stream(events))
}

