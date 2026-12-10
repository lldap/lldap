use crate::{
    auth_service::get_validation_results, tcp_backend_handler::TcpBackendHandler,
    tcp_server::AppState,
};
use actix_web::FromRequest;
use actix_web::HttpMessage;
use actix_web::{Error, HttpRequest, HttpResponse, error::JsonPayloadError, web};
use juniper::{
    Definition, OperationType, ScalarValue,
    http::{
        GraphQLBatchRequest, GraphQLRequest, graphiql::graphiql_source,
        playground::playground_source,
    },
};
use lldap_domain_handlers::handler::BackendHandler;
use lldap_graphql_server::api::Context;
use lldap_graphql_server::api::schema;
use tracing::warn;

async fn graphiql_route() -> Result<HttpResponse, Error> {
    let html = graphiql_source("/api/graphql", None);
    Ok(HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html))
}
async fn playground_route() -> Result<HttpResponse, Error> {
    let html = playground_source("/api/graphql", None);
    Ok(HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html))
}

#[derive(serde::Deserialize, Clone, PartialEq, Debug)]
struct GetGraphQLRequest {
    query: String,
    #[serde(rename = "operationName")]
    operation_name: Option<String>,
    variables: Option<String>,
}

impl<S> From<GetGraphQLRequest> for GraphQLRequest<S>
where
    S: ScalarValue,
{
    fn from(get_req: GetGraphQLRequest) -> Self {
        let GetGraphQLRequest {
            query,
            operation_name,
            variables,
        } = get_req;
        let variables = variables.map(|s| serde_json::from_str(&s).unwrap());
        Self::new(query, operation_name, variables)
    }
}

/// Actix GraphQL Handler for GET requests
pub async fn get_graphql_handler<Query, Mutation, Subscription, CtxT, S>(
    schema: &juniper::RootNode<Query, Mutation, Subscription, S>,
    context: &CtxT,
    req: HttpRequest,
) -> Result<HttpResponse, Error>
where
    Query: juniper::GraphQLTypeAsync<S, Context = CtxT>,
    Query::TypeInfo: Sync,
    Mutation: juniper::GraphQLTypeAsync<S, Context = CtxT>,
    Mutation::TypeInfo: Sync,
    Subscription: juniper::GraphQLSubscriptionType<S, Context = CtxT>,
    Subscription::TypeInfo: Sync,
    CtxT: Sync,
    S: ScalarValue + Send + Sync,
{
    let get_req = web::Query::<GetGraphQLRequest>::from_query(req.query_string())?;
    if let Ok(document) = juniper::parser::parse_document_source(&get_req.query, &schema.schema) {
        let is_mutation = document.iter().any(|definition| match definition {
            Definition::Operation(operation) => {
                operation.item.operation_type == OperationType::Mutation
                    && get_req.operation_name.as_deref().is_none_or(|name| {
                        operation.item.name.as_ref().map(|name| name.item) == Some(name)
                    })
            }
            Definition::Fragment(_) => false,
        });
        if is_mutation {
            return Ok(HttpResponse::MethodNotAllowed()
                .insert_header(("Allow", "POST"))
                .json(serde_json::json!({
                    "errors": [{"message": "GraphQL mutations must use POST"}]
                })));
        }
    }
    let req = GraphQLRequest::from(get_req.into_inner());
    let gql_response = req.execute(schema, context).await;
    let body_response = serde_json::to_string(&gql_response)?;
    let mut response = match gql_response.is_ok() {
        true => HttpResponse::Ok(),
        false => HttpResponse::BadRequest(),
    };
    Ok(response
        .content_type("application/json")
        .body(body_response))
}

/// Actix GraphQL Handler for POST requests
pub async fn post_graphql_handler<Query, Mutation, Subscription, CtxT, S>(
    schema: &juniper::RootNode<Query, Mutation, Subscription, S>,
    context: &CtxT,
    req: HttpRequest,
    mut payload: actix_http::Payload,
) -> Result<HttpResponse, Error>
where
    Query: juniper::GraphQLTypeAsync<S, Context = CtxT>,
    Query::TypeInfo: Sync,
    Mutation: juniper::GraphQLTypeAsync<S, Context = CtxT>,
    Mutation::TypeInfo: Sync,
    Subscription: juniper::GraphQLSubscriptionType<S, Context = CtxT>,
    Subscription::TypeInfo: Sync,
    CtxT: Sync,
    S: ScalarValue + Send + Sync,
{
    let req = match req.content_type() {
        "application/json" => {
            let body = String::from_request(&req, &mut payload).await?;
            serde_json::from_str::<GraphQLBatchRequest<S>>(&body)
                .map_err(JsonPayloadError::Deserialize)
        }
        "application/graphql" => {
            let body = String::from_request(&req, &mut payload).await?;
            Ok(GraphQLBatchRequest::Single(GraphQLRequest::new(
                body, None, None,
            )))
        }
        _ => Err(JsonPayloadError::ContentType),
    }?;
    let gql_batch_response = req.execute(schema, context).await;
    let gql_response = serde_json::to_string(&gql_batch_response)?;
    let mut response = match gql_batch_response.is_ok() {
        true => HttpResponse::Ok(),
        false => HttpResponse::BadRequest(),
    };
    Ok(response.content_type("application/json").body(gql_response))
}

async fn graphql_route<Handler: TcpBackendHandler + BackendHandler + Clone>(
    req: actix_web::HttpRequest,
    payload: actix_web::web::Payload,
    data: web::Data<AppState<Handler>>,
) -> Result<HttpResponse, Error> {
    let mut inner_payload = payload.into_inner();
    let validation_result = get_validation_results(&data, &req, &mut inner_payload)
        .await
        .map_err(|e| {
            warn!("Authentication failed: {}", e);
            e
        })?;
    if validation_result.scope == lldap_auth::access_control::CredentialScope::PasswordReset {
        return Err(actix_web::error::ErrorUnauthorized(
            "Password reset token cannot access GraphQL",
        ));
    }
    let context = Context::<Handler> {
        handler: data.backend_handler.clone(),
        validation_result,
    };
    let schema = &schema();
    let context = &context;
    match *req.method() {
        actix_http::Method::POST => post_graphql_handler(schema, context, req, inner_payload).await,
        actix_http::Method::GET => get_graphql_handler(schema, context, req).await,
        _ => Err(actix_web::error::UrlGenerationError::ResourceNotFound.into()),
    }
}

pub fn configure_endpoint<Backend>(cfg: &mut web::ServiceConfig)
where
    Backend: TcpBackendHandler + BackendHandler + Clone + 'static,
{
    let json_config = web::JsonConfig::default()
        .limit(4096)
        .error_handler(|err, _req| {
            // create custom error response
            log::error!("API error: {}", err);
            let msg = err.to_string();
            actix_web::error::InternalError::from_response(
                err,
                HttpResponse::BadRequest().body(msg),
            )
            .into()
        });
    cfg.app_data(json_config);
    cfg.app_data(web::PayloadConfig::new(1 << 24)); // Max payload size: 16MB, allows for a 12MB image.
    cfg.service(
        web::resource("/graphql")
            .route(web::post().to(graphql_route::<Backend>))
            .route(web::get().to(graphql_route::<Backend>)),
    );
    cfg.service(web::resource("/graphql/playground").route(web::get().to(playground_route)));
    cfg.service(web::resource("/graphql/graphiql").route(web::get().to(graphiql_route)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{http::StatusCode, test};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestContext(AtomicUsize);
    impl juniper::Context for TestContext {}

    struct Query;
    #[juniper::graphql_object(context = TestContext)]
    impl Query {
        fn count(context: &TestContext) -> i32 {
            context.0.load(Ordering::SeqCst) as i32
        }
    }

    struct Mutation;
    #[juniper::graphql_object(context = TestContext)]
    impl Mutation {
        fn increment(context: &TestContext) -> i32 {
            context.0.fetch_add(1, Ordering::SeqCst) as i32 + 1
        }
    }

    #[actix_web::test]
    async fn get_rejects_selected_mutation_without_executing_it() {
        let schema = juniper::RootNode::new(
            Query,
            Mutation,
            juniper::EmptySubscription::<TestContext>::new(),
        );
        let context = TestContext(AtomicUsize::new(0));
        let document = "query Read { count } mutation Write { increment }";

        for (query, operation_name) in [
            ("mutation { increment }", None),
            ("# comment\n mutation Write { increment }", Some("Write")),
            (document, Some("Write")),
        ] {
            let uri = format!(
                "/?query={}{}",
                urlencoding::encode(query),
                operation_name.map_or(String::new(), |name| format!("&operationName={name}"))
            );
            let request = test::TestRequest::get().uri(&uri).to_http_request();
            let response = get_graphql_handler(&schema, &context, request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(context.0.load(Ordering::SeqCst), 0);
        }

        for query in ["{ count }", document] {
            let uri = format!("/?query={}&operationName=Read", urlencoding::encode(query));
            let uri = if query == "{ count }" {
                format!("/?query={}", urlencoding::encode(query))
            } else {
                uri
            };
            let request = test::TestRequest::get().uri(&uri).to_http_request();
            let response = get_graphql_handler(&schema, &context, request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }

        let (request, payload) = test::TestRequest::post()
            .insert_header(("content-type", "application/json"))
            .set_payload(r#"{"query":"mutation { increment }"}"#)
            .to_http_parts();
        let response = post_graphql_handler(&schema, &context, request, payload)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(context.0.load(Ordering::SeqCst), 1);
    }
}
