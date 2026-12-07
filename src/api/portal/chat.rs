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
    ConversationQuery, CreateConversationRequest, ListConversationsQuery, SendMessageRequest,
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
    query: Result<Query<ConversationQuery>, QueryRejection>,
) -> Result<Json<ConversationDetail>, ApiError> {
    let Query(query) = query
        .map_err(|rejection| ApiError::portal(AppError::bad_request(rejection.body_text())))?;
    let (conversation, messages, has_more) = ChatService::new(state)
        .get(&principal, &id, query.before_seq, query.limit)
        .await?;
    let next_before_seq = messages.first().map(|m| m.seq).filter(|_| has_more);
    Ok(Json(ConversationDetail {
        conversation: conversation.into(),
        messages: messages.into_iter().map(ChatMessageDto::from).collect(),
        has_more,
        next_before_seq,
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::{Body, Bytes};
    use axum::http::{Method, Request};
    use serde_json::{Value, json};

    use super::*;
    use crate::api::v1::chat::test_support::{app, get_body, json, post_body, send};
    use crate::inference::service::testkit::*;
    use crate::llm::StreamFrame;
    use crate::state::{ModelPricing, PriceTier, ToolDescriptor, UsageEndpoint};

    struct Chat {
        harness: Harness,
        alice: axum::Router,
        bob: axum::Router,
    }

    async fn chat(replies: Vec<Vec<StreamFrame>>, tools: Vec<ToolDescriptor>) -> Chat {
        let mut harness = Harness::chat(replies, tools);
        Arc::get_mut(&mut harness.catalog).expect("unique").models[0].pricing = ModelPricing {
            tiers: vec![PriceTier {
                input_micro_usd_per_mtok: 1_000_000,
                output_micro_usd_per_mtok: 2_000_000,
                ..PriceTier::default()
            }],
        };
        let state = harness.state().await;
        insert_user(&state.db, "alice").await;
        insert_user(&state.db, "bob").await;
        Chat {
            alice: app(state.clone(), routes(), session_principal("alice")),
            bob: app(state, routes(), session_principal("bob")),
            harness,
        }
    }

    async fn create(app: &axum::Router, mcp_enabled: bool) -> String {
        let body = json!({"model_name": "test-model", "mcp_enabled": mcp_enabled});
        let (status, _, bytes) = post_body(app, "/api/portal/conversations", body).await;
        assert_eq!(status, StatusCode::CREATED);
        json(&bytes)["conversation"]["id"]
            .as_str()
            .expect("id")
            .to_owned()
    }

    /// `(event, data)` pairs of a Lite Chat SSE body.
    fn events(body: &Bytes) -> Vec<(String, Value)> {
        String::from_utf8_lossy(body)
            .split("\n\n")
            .filter_map(|block| {
                let mut lines = block.lines();
                let name = lines.next()?.strip_prefix("event: ")?.to_owned();
                let data = lines.next()?.strip_prefix("data: ")?;
                Some((name, serde_json::from_str(data).expect("event data")))
            })
            .collect()
    }

    fn names(events: &[(String, Value)]) -> Vec<&str> {
        events.iter().map(|(name, _)| name.as_str()).collect()
    }

    async fn say(
        app: &axum::Router,
        id: &str,
        content: &str,
    ) -> (StatusCode, Vec<(String, Value)>) {
        let uri = format!("/api/portal/conversations/{id}/messages");
        let (status, _, bytes) = post_body(app, &uri, json!({"content": content})).await;
        (status, events(&bytes))
    }

    async fn answer(
        app: &axum::Router,
        id: &str,
        message: &str,
        approved: bool,
    ) -> (StatusCode, Vec<(String, Value)>) {
        let uri = format!("/api/portal/conversations/{id}/approvals/{message}");
        let (status, _, bytes) = post_body(app, &uri, json!({"approved": approved})).await;
        (status, events(&bytes))
    }

    async fn messages(app: &axum::Router, id: &str) -> Vec<Value> {
        let (status, bytes) = get_body(app, &format!("/api/portal/conversations/{id}")).await;
        assert_eq!(status, StatusCode::OK);
        json(&bytes)["messages"]
            .as_array()
            .cloned()
            .expect("messages")
    }

    async fn request(app: &axum::Router, method: Method, uri: &str, body: Value) -> StatusCode {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        send(app, request).await.0
    }

    #[tokio::test]
    async fn conversations_are_private_to_their_owner() {
        let chat = chat(vec![text_reply("hi")], Vec::new()).await;
        let id = create(&chat.alice, false).await;
        let uri = format!("/api/portal/conversations/{id}");
        let (status, bytes) = get_body(&chat.alice, "/api/portal/conversations").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json(&bytes)["conversations"][0]["id"], id.as_str());
        let (_, bytes) = get_body(&chat.bob, "/api/portal/conversations").await;
        assert_eq!(json(&bytes)["conversations"], json!([]));

        let (status, _) = get_body(&chat.bob, &uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let rename = json!({"title": "mine now"});
        assert_eq!(
            request(&chat.bob, Method::PATCH, &uri, rename.clone()).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            request(&chat.bob, Method::DELETE, &uri, json!({})).await,
            StatusCode::NOT_FOUND
        );
        let (status, _) = say(&chat.bob, &id, "hello").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = answer(&chat.bob, &id, "any", true).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(chat.harness.catalog.requests().is_empty());

        assert_eq!(
            request(&chat.alice, Method::PATCH, &uri, rename).await,
            StatusCode::OK
        );
        assert_eq!(
            request(&chat.alice, Method::DELETE, &uri, json!({})).await,
            StatusCode::NO_CONTENT
        );
        let (status, _) = get_body(&chat.alice, &uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let unknown = json!({"model_name": "not-allowed"});
        let (status, _, _) = post_body(&chat.alice, "/api/portal/conversations", unknown).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_message_streams_events_and_is_stored() {
        let chat = chat(
            vec![text_reply("Hello there")],
            vec![tool("srv__search", true)],
        )
        .await;
        let id = create(&chat.alice, false).await;
        let (status, events) = say(&chat.alice, &id, "  Hi\nthere ").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            names(&events),
            ["message_start", "text_delta", "usage", "done"]
        );
        assert_eq!(events[0].1["model"], "test-model");
        assert_eq!(events[0].1["conversation_id"], id.as_str());
        assert_eq!(events[1].1["text"], "Hello there");
        let usage = &events[2].1;
        assert_eq!(
            (
                usage["input_tokens"].clone(),
                usage["output_tokens"].clone()
            ),
            (json!(10), json!(5))
        );
        assert_eq!(usage["cost_nusd"], 20_000);
        assert_eq!(usage["estimated"], false);
        assert_eq!(events[3].1["status"], "complete");
        assert_eq!(events[3].1["message_id"], events[0].1["message_id"]);

        let requests = chat.harness.catalog.requests();
        assert!(requests[0].0.tools.is_empty());
        assert_eq!(
            chat.harness.quota.reservations()[0].endpoint,
            UsageEndpoint::PortalChat
        );
        let stored = messages(&chat.alice, &id).await;
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[1]["status"], "complete");
        assert_eq!(stored[1]["content"][0]["text"], "Hello there");
        assert_eq!(stored[1]["input_tokens"], 10);
        let (_, bytes) = get_body(&chat.alice, &format!("/api/portal/conversations/{id}")).await;
        assert_eq!(json(&bytes)["conversation"]["title"], "Hi there");
    }

    #[tokio::test]
    async fn transcripts_come_in_pages() {
        let chat = chat(vec![text_reply("ok")], Vec::new()).await;
        let id = create(&chat.alice, false).await;
        for turn in 0..3 {
            let (status, _) = say(&chat.alice, &id, &format!("turn {turn}")).await;
            assert_eq!(status, StatusCode::OK);
        }
        let uri = format!("/api/portal/conversations/{id}");
        let (_, bytes) = get_body(&chat.alice, &format!("{uri}?limit=4")).await;
        let page = json(&bytes);
        let seqs = |page: &Value| -> Vec<i64> {
            page["messages"]
                .as_array()
                .expect("messages")
                .iter()
                .map(|m| m["seq"].as_i64().expect("seq"))
                .collect()
        };
        assert_eq!(seqs(&page), [3, 4, 5, 6]);
        assert_eq!(
            (page["has_more"].clone(), page["next_before_seq"].clone()),
            (json!(true), json!(3))
        );

        let (_, bytes) = get_body(&chat.alice, &format!("{uri}?limit=4&before_seq=3")).await;
        let older = json(&bytes);
        assert_eq!(seqs(&older), [1, 2]);
        assert_eq!(
            (older["has_more"].clone(), older["next_before_seq"].clone()),
            (json!(false), Value::Null)
        );
        assert_eq!(messages(&chat.alice, &id).await.len(), 6, "default page");
        let (status, _) = get_body(&chat.alice, &format!("{uri}?limit=x")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn tools_needing_approval_pause_and_resume() {
        let replies = vec![
            tool_reply(&[("c1", "srv__write", "{\"path\":\"a\"}")]),
            text_reply("written"),
        ];
        let chat = chat(replies, vec![tool("srv__write", false)]).await;
        let id = create(&chat.alice, true).await;
        let (_, events) = say(&chat.alice, &id, "write it").await;
        assert_eq!(
            names(&events),
            ["message_start", "usage", "tool_approval_required", "done"]
        );
        let message = events[0].1["message_id"].as_str().expect("id").to_owned();
        assert_eq!(events[2].1["tool_calls"][0]["name"], "srv__write");
        assert_eq!(events[3].1["status"], "pending_approval");
        assert!(chat.harness.tools.calls().is_empty());
        assert_eq!(
            messages(&chat.alice, &id).await[1]["status"],
            "pending_approval"
        );

        let (status, events) = answer(&chat.alice, &id, &message, true).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            names(&events),
            [
                "tool_result",
                "message_start",
                "text_delta",
                "usage",
                "done"
            ]
        );
        assert_eq!(events[0].1["call_id"], "c1");
        assert_eq!(events[0].1["is_error"], false);
        assert_eq!(events[4].1["status"], "complete");
        assert_eq!(chat.harness.tools.calls().len(), 1);
        let stored = messages(&chat.alice, &id).await;
        let roles: Vec<_> = stored
            .iter()
            .map(|m| m["role"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(roles, ["user", "assistant", "tool", "assistant"]);
        assert_eq!(stored[1]["status"], "complete");
        let history = &chat.harness.catalog.requests()[1].0.messages;
        assert_eq!(history[2].tool_call_id.as_deref(), Some("c1"));

        let (status, _) = answer(&chat.alice, &id, &message, true).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn denied_and_abandoned_approvals_record_error_results() {
        let replies = vec![tool_reply(&[("c1", "srv__write", "{}")])];
        let chat = chat(replies, vec![tool("srv__write", false)]).await;
        let id = create(&chat.alice, true).await;
        let (_, events) = say(&chat.alice, &id, "write it").await;
        let message = events[0].1["message_id"].as_str().expect("id").to_owned();
        let (status, events) = answer(&chat.alice, &id, &message, false).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(names(&events), ["tool_result", "done"]);
        assert_eq!(events[0].1["is_error"], true);
        assert_eq!(events[1].1["status"], "complete");
        assert!(chat.harness.tools.calls().is_empty());
        assert_eq!(chat.harness.catalog.requests().len(), 1);
        let stored = messages(&chat.alice, &id).await;
        assert_eq!(stored[1]["status"], "denied");
        assert_eq!(stored[2]["role"], "tool");
        assert!(stored[2]["error"].is_string());

        let (_, events) = say(&chat.alice, &id, "again").await;
        let pending = events[0].1["message_id"].as_str().expect("id").to_owned();
        let (_, _) = say(&chat.alice, &id, "never mind").await;
        let stored = messages(&chat.alice, &id).await;
        let abandoned = stored
            .iter()
            .find(|m| m["id"] == pending.as_str())
            .expect("message");
        assert_eq!(abandoned["status"], "denied");
        let last_history = &chat.harness.catalog.requests()[2].0.messages;
        let results = last_history
            .iter()
            .filter(|m| m.tool_call_id.is_some())
            .count();
        assert_eq!(results, 2);
    }

    #[tokio::test]
    async fn auto_run_tools_loop_with_one_reservation_per_call() {
        let replies = vec![
            tool_reply(&[("c1", "srv__search", "{\"q\":\"rust\"}")]),
            text_reply("found it"),
        ];
        let chat = chat(replies, vec![tool("srv__search", true)]).await;
        let id = create(&chat.alice, true).await;
        let (_, events) = say(&chat.alice, &id, "search").await;
        assert_eq!(
            names(&events),
            [
                "message_start",
                "usage",
                "tool_call",
                "tool_result",
                "message_start",
                "text_delta",
                "usage",
                "done"
            ]
        );
        assert_eq!(events[2].1["auto_run"], true);
        assert_eq!(events[2].1["arguments"], "{\"q\":\"rust\"}");
        assert_eq!(events[3].1["content"], "result of srv__search");
        assert_eq!(events[7].1["status"], "complete");
        assert_eq!(chat.harness.quota.reservations().len(), 2);
        assert_eq!(chat.harness.quota.settled().len(), 2);
        assert_eq!(messages(&chat.alice, &id).await.len(), 4);
    }
}
