use std::{env, sync::Arc, time::SystemTime};

use async_graphql::{Context, Object, Result};
use axum::Extension;
use base64::{Engine as _engine, prelude::BASE64_URL_SAFE_NO_PAD};
use hyper::{
    HeaderMap, StatusCode,
    header::{COOKIE, SET_COOKIE},
};
use jwt_simple::prelude::*;
use lib::utils::{
    api_responses::synthesize_graphql_response,
    auth::AuthClaim,
    cookie_parser::parse_cookies,
    custom_error::ExtendedError,
    models::{AdminPrivilege, ApiResponse, AuthorizationConstraint, EmailMQTTPayload},
};
use rsa::{
    Pkcs1v15Encrypt, RsaPublicKey,
    pkcs8::DecodePublicKey,
    rand_core::{OsRng, RngCore},
};
use rumqttc::v5::mqttbytes::QoS;
use surrealdb::{
    Surreal,
    engine::remote::ws::Client,
    types::{RecordId, RecordIdKey},
};
use tokio::fs;

use crate::{
    AppState,
    graphql::schemas::{
        role::{
            Department, DepartmentInput, DepartmentMetadata, Organization, OrganizationInput,
            Permission, PermissionInput, PermissionMetadata, Resource, ResourceInput,
            ResourceMetadata, RoleInput, RoleMetadata, SystemRole,
        },
        shared::GraphQLApiResponse,
        user::{
            ApiKey, ApiKeyInput, ApiKeyInputMetadata, AuthDetails, ClientPlatform, User, UserInput,
            UserLogins, UserUpdate,
        },
    },
    utils::{
        auth::{
            OAuthClientName, confirm_authentication, confirm_authorization, encrypt_for_native,
            fetch_user_roles, initiate_auth_code_grant_flow, navigate_to_redirect_url, sign_jwt,
            verify_login_credentials,
        },
        user::create_user,
    },
};

pub struct Mutation;

#[Object]
impl Mutation {
    /// User signup
    async fn sign_up(
        &self,
        ctx: &Context<'_>,
        mut user: UserInput,
    ) -> Result<GraphQLApiResponse<User>> {
        user.password = bcrypt::hash(user.password, bcrypt::DEFAULT_COST).map_err(|e| {
            tracing::error!("Bcrypt Error: {}", e);
            ExtendedError::new("Failed to sign up", StatusCode::BAD_REQUEST.as_str()).build()
        })?;

        user.dob = match &user.dob {
            Some(date_str) => Some(
                (chrono::DateTime::parse_from_rfc3339(date_str).map_err(|e| {
                    tracing::error!("Parse from rfc3339 error: {}", e);
                    ExtendedError::new("Failed to sign up", StatusCode::BAD_REQUEST.as_str())
                        .build()
                })?)
                .to_rfc3339(),
            ),
            None => None,
        };

        // User signup
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let response: Option<User> = create_user(db, user).await.map_err(|e| {
            tracing::error!("Error creating user: {}", e);
            ExtendedError::new("Failed to sign up", StatusCode::BAD_REQUEST.as_str()).build()
        })?;

        match response {
            Some(user) => {
                let api_response =
                    synthesize_graphql_response(ctx, &user, None).ok_or_else(|| {
                        tracing::error!("Failed to synthesize response!");
                        ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build()
                    })?;

                let Ok(shared_state) = ctx.data::<Extension<Arc<AppState>>>() else {
                    tracing::error!("Error extracting Shared State");
                    return Ok(api_response.into());
                };

                let auth_claim = AuthClaim { roles: vec![] };
                let token_duration = Duration::from_mins(15); // from minutes

                let Some(user_id) = (match user.id.key {
                    RecordIdKey::String(s) => Some(s.clone()),
                    _ => None,
                }) else {
                    return Err(ExtendedError::new(
                        "Bad Request",
                        StatusCode::BAD_REQUEST.as_str(),
                    )
                    .build());
                };

                let signed_jwt = sign_jwt(&auth_claim, token_duration, &user_id).await;

                let public_key_path = match env::var("RSA_PUBLIC_KEY_PATH") {
                    Ok(path) => path,
                    Err(e) => {
                        tracing::error!("Failed to get RSA_PUBLIC_KEY_PATH env var: {}", e);
                        return Ok(api_response.into());
                    }
                };

                let public_key_str = match fs::read_to_string(&public_key_path).await {
                    Ok(key) => key,
                    Err(e) => {
                        tracing::error!("Failed to read public key: {}", e);
                        return Ok(api_response.into());
                    }
                };

                let signed_jwt = match signed_jwt {
                    Ok(jwt) => jwt,
                    Err(e) => {
                        tracing::error!("Failed to sign JWT: {}", e);
                        return Ok(api_response.into());
                    }
                };

                let public_key = match RsaPublicKey::from_public_key_pem(&public_key_str) {
                    Ok(key) => key,
                    Err(e) => {
                        tracing::error!("Failed to parse public key: {}", e);
                        return Ok(api_response.into());
                    }
                };

                let mut rng = OsRng;

                let encrypted_token =
                    match public_key.encrypt(&mut rng, Pkcs1v15Encrypt, signed_jwt.as_bytes()) {
                        Ok(token) => token,
                        Err(e) => {
                            tracing::error!("Failed to encrypt token: {}", e);
                            return Ok(api_response.into());
                        }
                    };

                let Ok(auth_service) = env::var("OAUTH_SERVICE") else {
                    tracing::error!("Failed to get OAUTH_SERVICE env var");

                    return Ok(api_response.into());
                };

                let encoded_token = BASE64_URL_SAFE_NO_PAD.encode(&encrypted_token[..]);

                let verification_url =
                    format!("{}/verify-email?token={}", auth_service, encoded_token);

                let Ok(email_verification_template_id) = env::var("EMAIL_VERIFICATION_TEMPLATE_ID")
                else {
                    tracing::error!("Failed to get EMAIL_VERIFICATION_TEMPLATE_ID env var");

                    return Ok(api_response.into());
                };
                let Ok(business_name) = env::var("BUSINESS_NAME") else {
                    tracing::error!("Failed to get BUSINESS_NAME env var");

                    return Ok(api_response.into());
                };
                let Ok(business_address) = env::var("BUSINESS_ADDRESS") else {
                    tracing::error!("Failed to get BUSINESS_ADDRESS env var");

                    return Ok(api_response.into());
                };
                let Ok(smtp_user) = env::var("SMTP_USER") else {
                    tracing::error!("Failed to get SMTP_USER env var");

                    return Ok(api_response.into());
                };

                let current_year = {
                    let now = SystemTime::now();
                    let datetime: chrono::DateTime<chrono::Utc> = now.into();
                    datetime.format("%Y").to_string()
                };

                let email_payload = EmailMQTTPayload {
                    recipient: user.email.clone(),
                    subject: "Email Address Verification".to_string(),
                    template_id: email_verification_template_id,
                    variables: serde_json::json!({
                        "verification_url": verification_url,
                        "business_name": business_name,
                        "business_address": business_address,
                        "business_email": smtp_user,
                        "current_year": current_year
                    }),
                    attachments: None,
                };

                let encoded_payload = match serde_json::to_vec(&email_payload) {
                    Ok(payload) => payload,
                    Err(e) => {
                        tracing::error!("Error serializing Email Payload: {:?}", e);
                        return Ok(api_response.into());
                    }
                };

                if let Err(e) = shared_state
                    .mqtt_client
                    .publish("email/send", QoS::AtLeastOnce, false, encoded_payload)
                    .await
                {
                    tracing::error!("Failed to publish email/send event: {}", e);

                    return Ok(api_response.into());
                }
                Ok(api_response.into())
            }
            None => Err(
                ExtendedError::new("Failed to sign up", StatusCode::BAD_REQUEST.as_str()).build(),
            ),
        }
    }

    /// Create system role
    async fn create_system_role(
        &self,
        ctx: &Context<'_>,
        mut role_input: RoleInput,
        role_metadata: RoleMetadata,
    ) -> Result<GraphQLApiResponse<SystemRole>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;
        // let header_map = ctx.data_opt::<HeaderMap>();

        let authenticated = confirm_authentication(db, ctx).await?;

        let authenticated_ref = &authenticated;

        // Evaluate admin permissions here to restrict the Admin from giving Superadmin privileges. Constraint is already effected in the database.
        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["write:role".into()],
        };

        let authorized =
            confirm_authorization(db, authenticated_ref, &authorization_constraint).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        match role_metadata.admin_privilege {
            AdminPrivilege::Admin => {
                role_input.is_admin = true;
            }
            _ => {}
        };

        role_input.created_by = Some(RecordId::new("user", authenticated_ref.sub.clone()));

        let mut create_role_query = db
            .query(
                "
                BEGIN TRANSACTION;
                LET $user = type::record('user', $user_id);

                IF ($role_metadata.organization_id IS NONE AND $role_metadata.department_id IS NONE) OR ($role_metadata.organization_id IS NOT NONE AND $role_metadata.department_id IS NOT NONE) {
                    THROW 'Invalid Input: Check organization_id and/or department_id!';
                };

                LET $created_role = (CREATE role CONTENT $role_input RETURN AFTER);
                LET $role_record_id = (SELECT VALUE id FROM $created_role);
                FOR $permission_id IN $role_metadata.permission_ids {
                    LET $permission = type::record('permission', $permission_id);

                    LET $permission_is_admin = (SELECT VALUE is_admin FROM ONLY $permission);

                    IF $permission_is_admin AND !$role_input.is_admin {
                        THROW 'Invalid Input: An admin permission cannot be granted to a non-admin user!';
                    };

                    RELATE $role_record_id -> granted -> $permission;
                };
                IF $role_metadata.organization_id IS NOT NONE {
                    LET $organization = type::record('organization', $role_metadata.organization_id);

                    RELATE $role_record_id -> is_under -> $organization;
                };

                IF $role_metadata.department_id IS NOT NONE {
                    LET $department = type::record('department', $role_metadata.department_id);

                    RELATE $role_record_id -> is_under -> $department;
                };

                RETURN $created_role;
                COMMIT TRANSACTION;
                ",
            )
            .bind(("role_input", role_input))
            .bind(("role_metadata", role_metadata))
            .bind(("user_id", authenticated_ref.sub.to_owned()))
            .await
            .map_err(|e| {
                tracing::error!("Error creating role: {}", e);
                ExtendedError::new("Failed to create role", StatusCode::BAD_REQUEST.as_str())
                    .build()
            })?;

        let user_role: Option<SystemRole> = create_role_query.take(8).map_err(|e| {
            tracing::error!("Failed to create role: {}", e);
            ExtendedError::new("Failed to create role", StatusCode::BAD_REQUEST.as_str()).build()
        })?;

        match user_role {
            Some(role) => {
                let api_response = synthesize_graphql_response(ctx, &role, Some(authenticated_ref))
                    .ok_or_else(|| {
                        tracing::error!("Failed to synthesize response!");
                        ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build()
                    })?;

                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to create role",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// User signin
    async fn sign_in(
        &self,
        ctx: &Context<'_>,
        raw_user_details: UserLogins,
    ) -> Result<GraphQLApiResponse<AuthDetails>> {
        let user_details = raw_user_details.transformed();
        let headers = ctx.data::<HeaderMap>().map_err(|e| {
            tracing::error!("Error HeaderMap: {:?}", e);
            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build()
        })?;
        let platform = ClientPlatform::from_headers(headers);

        let api_response: ApiResponse<AuthDetails>;

        match user_details.oauth_client {
            Some(oauth_client) => {
                let oauth_client_instance = initiate_auth_code_grant_flow(oauth_client).await?;

                // navigate_to_redirect_url now takes `platform` too:
                //   Web    -> sets the csrf/state cookie exactly as before, returns None
                //   Native -> skips Set-Cookie entirely, returns Some(state) instead
                // (PKCE code_verifier should ride along with `state` the same way —
                // bundle both into one opaque signed blob if you'd rather not add a
                // second field.)
                let (redirect_url, native_state) =
                    navigate_to_redirect_url(oauth_client_instance, ctx, oauth_client, platform)
                        .await
                        .map_err(|e| {
                            tracing::error!("Failed to navigate to redirect url: {}", e);
                            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                .build()
                        })?;

                api_response = synthesize_graphql_response(
                    ctx,
                    &AuthDetails {
                        url: Some(redirect_url),
                        token: None,
                        encrypted_state: native_state,
                        refresh_token: None,
                        oauth_client: Some(oauth_client),
                    },
                    None,
                )
                .ok_or_else(|| {
                    tracing::error!("Failed to synthesize response!");
                    ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build()
                })?;

                Ok(api_response.into())
            }
            None => {
                let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
                    tracing::error!("Error extracting Surreal Client: {:?}", e);
                    ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str())
                        .build()
                })?;

                let verified_credentials = verify_login_credentials(db, &raw_user_details).await;

                match &verified_credentials {
                    Ok(user) => {
                        let Some(user_id) = (match &user.id.key {
                            RecordIdKey::String(s) => Some(s.clone()),
                            _ => None,
                        }) else {
                            return Err(ExtendedError::new(
                                "Bad Request",
                                StatusCode::BAD_REQUEST.as_str(),
                            )
                            .build());
                        };

                        let refresh_token_expiry_duration = Duration::from_days(30);
                        let access_token_expiry_duration = Duration::from_mins(5);

                        let user_roles = fetch_user_roles(db, &user_id, None).await?;
                        let auth_claim = AuthClaim { roles: user_roles };

                        let token_str =
                            sign_jwt(&auth_claim, access_token_expiry_duration, &user_id)
                                .await
                                .map_err(|e| {
                                    tracing::error!("Failed to sign Access Token: {}", e);
                                    ExtendedError::new(
                                        "Internal Server Error",
                                        StatusCode::INTERNAL_SERVER_ERROR.as_str(),
                                    )
                                    .build()
                                })?;

                        let refresh_token_str =
                            sign_jwt(&auth_claim, refresh_token_expiry_duration, &user_id)
                                .await
                                .map_err(|e| {
                                    tracing::error!("Failed to sign Refresh Token: {}", e);
                                    ExtendedError::new(
                                        "Internal Server Error",
                                        StatusCode::INTERNAL_SERVER_ERROR.as_str(),
                                    )
                                    .build()
                                })?;

                        let public_key_path = env::var("RSA_PUBLIC_KEY_PATH").map_err(|e| {
                            tracing::error!("Failed to get RSA_PUBLIC_KEY_PATH env var: {}", e);
                            ExtendedError::new(
                                "Internal Server Error",
                                StatusCode::INTERNAL_SERVER_ERROR.as_str(),
                            )
                            .build()
                        })?;

                        let public_key_str =
                            fs::read_to_string(&public_key_path).await.map_err(|e| {
                                tracing::error!("Failed to read public key: {}", e);
                                ExtendedError::new(
                                    "Internal Server Error",
                                    StatusCode::INTERNAL_SERVER_ERROR.as_str(),
                                )
                                .build()
                            })?;

                        let public_key = RsaPublicKey::from_public_key_pem(&public_key_str)
                            .map_err(|e| {
                                tracing::error!("Failed to parse public key: {}", e);
                                ExtendedError::new(
                                    "Internal Server Error",
                                    StatusCode::INTERNAL_SERVER_ERROR.as_str(),
                                )
                                .build()
                            })?;

                        let mut rng = OsRng;
                        let encrypted_token = public_key
                            .encrypt(&mut rng, Pkcs1v15Encrypt, refresh_token_str.as_bytes())
                            .map_err(|e| {
                                tracing::error!("Failed to encrypt token: {}", e);
                                ExtendedError::new(
                                    "Internal Server Error",
                                    StatusCode::INTERNAL_SERVER_ERROR.as_str(),
                                )
                                .build()
                            })?;

                        let encoded_encrypted_token =
                            BASE64_URL_SAFE_NO_PAD.encode(&encrypted_token[..]);

                        let details = match platform {
                            ClientPlatform::Web => {
                                ctx.insert_http_header(
                                    SET_COOKIE,
                                    "oauth_client=; SameSite=Strict; Secure; HttpOnly; Path=/"
                                        .to_string(),
                                );

                                ctx.append_http_header(
                                    SET_COOKIE,
                                    format!(
                                        "t={}; Max-Age={}; SameSite=Strict; Secure; HttpOnly; Path=/",
                                        encoded_encrypted_token,
                                        refresh_token_expiry_duration.as_secs(),
                                    ),
                                );

                                AuthDetails {
                                    token: Some(token_str),
                                    url: None,
                                    encrypted_state: None,
                                    refresh_token: None, // stays cookie-only for browsers
                                    oauth_client: None,
                                }
                            }
                            ClientPlatform::Native => {
                                // No shared cookie jar with the app's HTTP client — hand the
                                // same RSA-encrypted value back in the body instead. It's the
                                // exact bytes that would've gone in the cookie, so this isn't
                                // weaker crypto, just a different transport. The app stores it
                                // via tauri_plugin_store, same as the access token already is.
                                AuthDetails {
                                    token: Some(token_str),
                                    url: None,
                                    encrypted_state: None,
                                    refresh_token: Some(encoded_encrypted_token),
                                    oauth_client: None,
                                }
                            }
                        };

                        api_response = synthesize_graphql_response(ctx, &details, None)
                            .ok_or_else(|| {
                                tracing::error!("Failed to synthesize response!");
                                ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                    .build()
                            })?;

                        Ok(api_response.into())
                    }
                    Err(e) => {
                        tracing::error!("Error signing in: {}", e);
                        Err(ExtendedError::new(
                            "Invalid credentials",
                            StatusCode::BAD_REQUEST.as_str(),
                        )
                        .build())
                    }
                }
            }
        }
    }

    /// Sign out
    async fn sign_out(&self, ctx: &Context<'_>) -> Result<GraphQLApiResponse<bool>> {
        // Clear the refresh token cookie
        ctx.insert_http_header(SET_COOKIE, format!("t=; Path=/; Max-Age=0"));
        ctx.append_http_header(
            SET_COOKIE,
            format!("oauth_user_roles_jwt=; Path=/; Max-Age=0"),
        );
        ctx.append_http_header(SET_COOKIE, format!("oauth_client=; Path=/; Max-Age=0"));

        // TODO: Add logic to revoke tokens/delete sessions

        let api_response = synthesize_graphql_response(ctx, &true, None).ok_or_else(|| {
            tracing::error!("Failed to synthesize response!");
            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build()
        })?;
        Ok(api_response.into())
    }

    /// Update user details
    async fn update_user(
        &self,
        ctx: &Context<'_>,
        mut user: UserUpdate,
    ) -> Result<GraphQLApiResponse<User>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;
        let authenticated_ref = &authenticated;

        // Evaluate admin permissions here to restrict the Admin from giving Superadmin
        // privileges. Constraint is already effected in the database.
        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["write:user".into()],
        };

        let authorized =
            confirm_authorization(db, authenticated_ref, &authorization_constraint).await?;

        // Take the id out of the update payload — it's used for routing, not for the merge.
        let Some(user_id) = user.id.take() else {
            tracing::error!("User ID was not provided in request body!");
            return Err(
                ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build(),
            );
        };

        if authenticated_ref.sub != user_id && !authorized {
            tracing::error!("User is neither admin nor resource owner!");
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        // Hash the password if present; leave it otherwise.
        if let Some(password) = user.password.take() {
            let hashed = bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|e| {
                tracing::error!("Bcrypt Error: {}", e);
                ExtendedError::new("Failed to sign up", StatusCode::BAD_REQUEST.as_str()).build()
            })?;
            user.password = Some(hashed);
        }

        let response: Option<User> =
            db.update(("user", user_id))
                .merge(user)
                .await
                .map_err(|e| {
                    tracing::error!("Failed to update user: {}", e);
                    ExtendedError::new("Failed to update user", StatusCode::BAD_REQUEST.as_str())
                        .build()
                })?;

        match response {
            Some(user) => {
                let api_response = synthesize_graphql_response(ctx, &user, Some(authenticated_ref))
                    .ok_or_else(|| {
                        tracing::error!("Failed to synthesize response!");
                        ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build()
                    })?;

                Ok(api_response.into())
            }
            None => {
                Err(ExtendedError::new("User not found", StatusCode::NOT_FOUND.as_str()).build())
            }
        }
    }

    /// Assign a role to a user
    async fn assign_system_role(
        &self,
        ctx: &Context<'_>,
        role_id: String,
        user_id: String,
    ) -> Result<GraphQLApiResponse<SystemRole>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authenticated_ref = &authenticated;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["assign:role".into()],
        };

        let authorized =
            confirm_authorization(db, authenticated_ref, &authorization_constraint).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        let mut assign_role_query = db
            .query(
                "
                BEGIN TRANSACTION;
                LET $role = type::record('role', $role_id);
                LET $user = type::record('user', $user_id);
                LET $role_creator = (SELECT VALUE created_by FROM ONLY $role LIMIT 1);

                LET $role_is_under_user_org = array::len((SELECT * FROM role WHERE id = $role AND ->is_under->(organization WHERE created_by = $user))) > 0 || array::len((SELECT * FROM role WHERE id = $role AND @.{..}(->is_under->department)->is_under->(organization WHERE created_by = $user))) > 0;
               	LET $role_is_under_user_dep = array::len((SELECT * FROM role WHERE id = $role AND ->is_under->(department WHERE created_by = $user))) > 0 || array::len((SELECT * FROM role WHERE id = $role AND @.{..}(->is_under->department)->is_under->(department WHERE created_by = $user))) > 0;

                IF $role_creator != $user AND !$role_is_under_user_org AND !$role_is_under_user_dep {
                    THROW 'Forbidden!';
                };

                RELATE $user->assigned->$role CONTENT {
                  is_default: false
                };

                LET $role = SELECT * FROM ONLY $role LIMIT 1;
                RETURN $role;
                COMMIT TRANSACTION;
                ",
            )
            .bind(("role_id", role_id))
            .bind(("user_id", user_id))
            .await
            .map_err(|e| {
                tracing::error!("Error assigning role: {}", e);
                ExtendedError::new("Failed to assign role", StatusCode::BAD_REQUEST.as_str())
                    .build()
            })?;

        let user_role: Option<SystemRole> = assign_role_query.take(9).map_err(|e| {
            tracing::error!("Failed to assign role: {}", e);
            ExtendedError::new("Failed to assign role", StatusCode::BAD_REQUEST.as_str()).build()
        })?;

        match user_role {
            Some(role) => {
                let api_response = synthesize_graphql_response(ctx, &role, Some(authenticated_ref))
                    .ok_or_else(|| {
                        tracing::error!("Failed to synthesize response!");
                        ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build()
                    })?;
                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to assign role",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// Assign a role to a user
    async fn revoke_system_role(
        &self,
        ctx: &Context<'_>,
        role_id: String,
        user_id: String,
    ) -> Result<GraphQLApiResponse<SystemRole>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authenticated_ref = &authenticated;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["revoke:role".into()],
        };

        let authorized =
            confirm_authorization(db, authenticated_ref, &authorization_constraint).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        let mut assign_role_query = db
            .query(
                "
                BEGIN TRANSACTION;
                LET $role = type::record('role', $role_id);
                LET $user = type::record('user', $user_id);
                LET $role_creator = (SELECT VALUE created_by FROM ONLY $role LIMIT 1);

                LET $role_is_under_user_org = array::len((SELECT * FROM role WHERE id = $role AND ->is_under->(organization WHERE created_by = $user))) > 0 || array::len((SELECT * FROM role WHERE id = $role AND @.{..}(->is_under->department)->is_under->(organization WHERE created_by = $user))) > 0;
               	LET $role_is_under_user_dep = array::len((SELECT * FROM role WHERE id = $role AND ->is_under->(department WHERE created_by = $user))) > 0 || array::len((SELECT * FROM role WHERE id = $role AND @.{..}(->is_under->department)->is_under->(department WHERE created_by = $user))) > 0;

                IF $role_creator != $user AND !$role_is_under_user_org AND !$role_is_under_user_dep {
                    THROW 'Forbidden!';
                };

                DELETE $user->assigned WHERE out = $role;

                LET $role = SELECT * FROM ONLY $role LIMIT 1;
                RETURN $role;
                COMMIT TRANSACTION;
                ",
            )
            .bind(("role_id", role_id))
            .bind(("user_id", user_id))
            .await
            .map_err(|e| {
                tracing::error!("Error assigning role: {}", e);
                ExtendedError::new("Failed to assign role", StatusCode::BAD_REQUEST.as_str())
                    .build()
            })?;

        let user_role: Option<SystemRole> = assign_role_query.take(9).map_err(|e| {
            tracing::error!("Failed to assign role: {}", e);
            ExtendedError::new("Failed to assign role", StatusCode::BAD_REQUEST.as_str()).build()
        })?;

        match user_role {
            Some(role) => {
                let api_response = synthesize_graphql_response(ctx, &role, Some(authenticated_ref))
                    .ok_or_else(|| {
                        tracing::error!("Failed to synthesize response!");
                        ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str()).build()
                    })?;
                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to assign role",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// Create organization
    async fn create_organization(
        &self,
        ctx: &Context<'_>,
        mut organization_input: OrganizationInput,
    ) -> Result<GraphQLApiResponse<Organization>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["write:organization".into()],
        };

        let authenticated_ref = &authenticated;

        let authorized =
            confirm_authorization(db, authenticated_ref, &authorization_constraint).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        organization_input.created_by = Some(RecordId::new("user", authenticated_ref.sub.clone()));

        let mut create_organization_query = db
            .query(
                "
                (CREATE ONLY organization CONTENT $organization_input RETURN AFTER)
                ",
            )
            .bind(("organization_input", organization_input))
            .await
            .map_err(|e| {
                tracing::error!("Error creating organization: {}", e);
                ExtendedError::new(
                    "Failed to create organization",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        let organization_response: Option<Organization> =
            create_organization_query.take(0).map_err(|e| {
                tracing::error!("Failed to create organization: {}", e);
                ExtendedError::new(
                    "Failed to create organization",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        match organization_response {
            Some(organization) => {
                let api_response =
                    synthesize_graphql_response(ctx, &organization, Some(authenticated_ref))
                        .ok_or_else(|| {
                            tracing::error!("Failed to synthesize response!");
                            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                .build()
                        })?;

                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to create organization",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// Create department
    async fn create_department(
        &self,
        ctx: &Context<'_>,
        mut department_input: DepartmentInput,
        department_metadata: DepartmentMetadata,
    ) -> Result<GraphQLApiResponse<Department>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["write:department".into()],
        };

        let authenticated_ref = &authenticated;

        let authorized =
            confirm_authorization(db, authenticated_ref, &authorization_constraint).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        department_input.created_by = Some(RecordId::new("user", authenticated_ref.sub.clone()));

        let mut create_department_query = db
            .query(
                "
                BEGIN TRANSACTION;
                IF $department_metadata.organization_id {
                    LET $org = type::record('organization', $department_metadata.organization_id);
                    IF !($org.exists()) {
                        THROW 'Invalid Input';
                    };
                    LET $created_department = (CREATE department CONTENT $department_input RETURN AFTER);
                    LET $department_id = (SELECT VALUE id FROM ONLY $created_department LIMIT 1);
                    RELATE $department_id -> is_under -> $org;

                    RETURN $created_department;
                } ELSE IF $department_metadata.department_id {
                    LET $dep = type::record('department', $department_metadata.department_id);
                    IF !($dep.exists()) {
                        THROW 'Invalid Input';
                    };
                    LET $created_department = (CREATE department CONTENT $department_input RETURN AFTER);
                    LET $department_id = (SELECT VALUE id FROM ONLY $created_department LIMIT 1);
                    RELATE $department_id -> is_under -> $dep;

                    RETURN $created_department;
                } ELSE {
                    THROW 'Invalid Input';
                };

                COMMIT TRANSACTION;
                ",
            )
            .bind(("department_input", department_input))
            .bind(("department_metadata", department_metadata))
            .await
            .map_err(|e| {
                tracing::error!("Error creating department: {}", e);
                ExtendedError::new(
                    "Failed to create department",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        let department_response: Option<Department> =
            create_department_query.take(1).map_err(|e| {
                tracing::error!("Failed to create department: {}", e);
                ExtendedError::new(
                    "Failed to create department",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        match department_response {
            Some(department) => {
                let api_response =
                    synthesize_graphql_response(ctx, &department, Some(authenticated_ref))
                        .ok_or_else(|| {
                            tracing::error!("Failed to synthesize response!");
                            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                .build()
                        })?;

                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to create department",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// Switch user role
    async fn switch_role(
        &self,
        ctx: &Context<'_>,
        role_id: String,
    ) -> Result<GraphQLApiResponse<AuthDetails>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;
        let header_map = ctx.data_opt::<HeaderMap>();
        let platform = ctx
            .data::<ClientPlatform>()
            .copied()
            .unwrap_or(ClientPlatform::Web);

        let authenticated = confirm_authentication(db, ctx).await?;

        let authenticated_ref = &authenticated;

        match header_map {
            Some(headers) => {
                match headers.get(COOKIE) {
                    Some(cookie_header) => {
                        let cookies_str = cookie_header.to_str().map_err(|e| {
                            tracing::error!("Error parsing cookie header: {}", e);
                            ExtendedError::new(
                                "Malformed request",
                                StatusCode::BAD_REQUEST.as_str(),
                            )
                            .build()
                        })?;
                        let cookies = parse_cookies(cookies_str);

                        let user_roles =
                            fetch_user_roles(db, authenticated_ref.sub.as_str(), Some(&role_id))
                                .await
                                .map_err(|e| {
                                    tracing::error!("Failed to fetch default roles: {}", e);
                                    ExtendedError::new(
                                        "Unauthorized",
                                        StatusCode::UNAUTHORIZED.as_str(),
                                    )
                                    .build()
                                })?;

                        let auth_claim = AuthClaim {
                            roles: user_roles.to_vec(),
                        };

                        let refresh_token_expiry_duration = Duration::from_days(30); // from days

                        let refresh_token_str = sign_jwt(
                            &auth_claim,
                            refresh_token_expiry_duration,
                            authenticated_ref.sub.as_str(),
                        )
                        .await
                        .map_err(|e| {
                            tracing::error!("Failed to sign access token: {}", e);
                            ExtendedError::new("Unauthorized", StatusCode::UNAUTHORIZED.as_str())
                                .build()
                        })?;

                        let api_response: ApiResponse<AuthDetails>;

                        // Check if oauth_client cookie is present
                        match cookies.get("oauth_client") {
                            Some(oauth_client) => {
                                if oauth_client.is_empty() {
                                    let access_token_expiry_duration = Duration::from_mins(5); // from minutes

                                    let access_token_str = sign_jwt(
                                        &auth_claim,
                                        access_token_expiry_duration,
                                        authenticated_ref.sub.as_str(),
                                    )
                                    .await
                                    .map_err(|e| {
                                        tracing::error!("Failed to sign access token: {}", e);
                                        ExtendedError::new(
                                            "Unauthorized",
                                            StatusCode::UNAUTHORIZED.as_str(),
                                        )
                                        .build()
                                    })?;

                                    // Set the refresh token cookie
                                    ctx.append_http_header(
                                        SET_COOKIE,
                                        format!(
                                            "t={}; Max-Age={}; SameSite=Strict; Secure; HttpOnly; Path=/",
                                            refresh_token_str,
                                            refresh_token_expiry_duration.as_secs(),
                                        ),
                                    );

                                    let refresh_token_for_native = match platform {
                                                    ClientPlatform::Web => {
                                                        ctx.append_http_header(
                                                            SET_COOKIE,
                                                            format!(
                                                                "t={}; Max-Age={}; SameSite=Strict; Secure; HttpOnly; Path=/",
                                                                refresh_token_str,
                                                                refresh_token_expiry_duration.as_secs(),
                                                            ),
                                                        );
                                                        None
                                                    }
                                                    ClientPlatform::Native => Some(encrypt_for_native(&refresh_token_str).map_err(|e| {
                                                        tracing::error!("Failed to encrypt refresh token for native: {}", e);
                                                        ExtendedError::new(
                                                            "Internal Server Error",
                                                            StatusCode::INTERNAL_SERVER_ERROR.as_str(),
                                                        )
                                                        .build()
                                                    })?),
                                                };

                                    api_response = synthesize_graphql_response(
                                        ctx,
                                        &AuthDetails {
                                            token: Some(access_token_str),
                                            url: None,
                                            encrypted_state: None,
                                            refresh_token: refresh_token_for_native,
                                            oauth_client: matches!(
                                                platform,
                                                ClientPlatform::Native
                                            )
                                            .then(|| OAuthClientName::from_str(oauth_client)),
                                        },
                                        Some(authenticated_ref),
                                    )
                                    .ok_or_else(|| {
                                        tracing::error!("Failed to synthesize response!");
                                        ExtendedError::new(
                                            "Bad Request",
                                            StatusCode::BAD_REQUEST.as_str(),
                                        )
                                        .build()
                                    })?;

                                    Ok(api_response.into())
                                } else {
                                    // Set the refresh token cookie
                                    ctx.append_http_header(
                                        SET_COOKIE,
                                        format!(
                                            "oauth_user_roles_jwt={}; Max-Age={}; SameSite=Strict; Secure; HttpOnly; Path=/",
                                            refresh_token_str,
                                            refresh_token_expiry_duration.as_secs(),
                                        ),
                                    );

                                    api_response = synthesize_graphql_response(
                                        ctx,
                                        &AuthDetails {
                                            token: None,
                                            url: None,
                                            encrypted_state: None,
                                            refresh_token: None,
                                            oauth_client: None,
                                        },
                                        Some(authenticated_ref),
                                    )
                                    .ok_or_else(|| {
                                        tracing::error!("Failed to synthesize response!");
                                        ExtendedError::new(
                                            "Bad Request",
                                            StatusCode::BAD_REQUEST.as_str(),
                                        )
                                        .build()
                                    })?;

                                    Ok(api_response.into())
                                }
                            }
                            None => Err(ExtendedError::new(
                                "Malformed request",
                                StatusCode::BAD_REQUEST.as_str(),
                            )
                            .build()),
                        }
                    }
                    None => Err(ExtendedError::new(
                        "Malformed request",
                        StatusCode::BAD_REQUEST.as_str(),
                    )
                    .build()),
                }
            }
            None => Err(
                ExtendedError::new("Malformed request", StatusCode::BAD_REQUEST.as_str()).build(),
            ),
        }
    }

    /// Create a new permission
    async fn create_permission(
        &self,
        ctx: &Context<'_>,
        mut permission_input: PermissionInput,
        permission_metadata: PermissionMetadata,
    ) -> Result<GraphQLApiResponse<Permission>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["write:permission".into()],
        };

        let authenticated_ref = &authenticated;
        let authorization_constraint_ref = &authorization_constraint;

        let authorized =
            confirm_authorization(db, authenticated_ref, authorization_constraint_ref).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        match permission_metadata.admin_privilege {
            AdminPrivilege::Admin => {
                permission_input.is_admin = true;
            }
            AdminPrivilege::SuperAdmin => {
                permission_input.is_super_admin = true;
            }
            _ => {}
        };

        permission_input.created_by = Some(RecordId::new("user", authenticated_ref.sub.clone()));
        permission_input.resource = Some(RecordId::new(
            "resource",
            permission_metadata.resource_id.clone(),
        ));

        let mut create_permission_query = db
            .query(
                "
                BEGIN TRANSACTION;
                LET $permission = (CREATE permission CONTENT $permission_input RETURN AFTER);
                LET $permission_id = (SELECT VALUE id FROM ONLY $permission LIMIT 1);
                LET $super_admin_roles = (SELECT VALUE id FROM role WHERE is_super_admin);
                RELATE $super_admin_roles -> granted -> $permission_id;
                RETURN (SELECT * FROM $permission FETCH resource);
                COMMIT TRANSACTION;
                ",
            )
            .bind(("permission_input", permission_input))
            .await
            .map_err(|e| {
                tracing::error!("Error creating permission: {}", e);
                ExtendedError::new(
                    "Failed to create permission",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        let permission_response: Option<Permission> =
            create_permission_query.take(5).map_err(|e| {
                tracing::error!("Failed to create permission: {}", e);
                ExtendedError::new(
                    "Failed to create permission",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        match permission_response {
            Some(permission) => {
                let api_response =
                    synthesize_graphql_response(ctx, &permission, Some(authenticated_ref))
                        .ok_or_else(|| {
                            tracing::error!("Failed to synthesize response!");
                            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                .build()
                        })?;

                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to create permission",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// Grant a permission to a role
    async fn grant_permission(
        &self,
        ctx: &Context<'_>,
        permission_id: String,
        role_id: String,
    ) -> Result<GraphQLApiResponse<Permission>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["grant:permission".into()],
        };

        let authenticated_ref = &authenticated;
        let authorization_constraint_ref = &authorization_constraint;

        let authorized =
            confirm_authorization(db, authenticated_ref, authorization_constraint_ref).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        let mut grant_permission_query = db
            .query(
                "
                BEGIN TRANSACTION;
                LET $permission = type::record('permission', $permission_id);
                LET $role = type::record('role', $role_id);
                LET $user = type::record('user', $user_id);
                LET $role_creator = (SELECT VALUE created_by FROM ONLY $role LIMIT 1);

                LET $role_is_under_user_org = array::len((SELECT * FROM role WHERE id = $role AND ->is_under->(organization WHERE created_by = $user))) > 0 || array::len((SELECT * FROM role WHERE id = $role AND @.{..}(->is_under->department)->is_under->(organization WHERE created_by = $user))) > 0;
               	LET $role_is_under_user_dep = array::len((SELECT * FROM role WHERE id = $role AND ->is_under->(department WHERE created_by = $user))) > 0 || array::len((SELECT * FROM role WHERE id = $role AND @.{..}(->is_under->department)->is_under->(department WHERE created_by = $user))) > 0;

                IF $role_creator != $user AND !$role_is_under_user_org AND !$role_is_under_user_dep {
                    THROW 'Forbidden!';
                };

                LET $permission_privileges = (SELECT is_admin, is_super_admin FROM ONLY $permission);
                LET $role_privileges = (SELECT is_admin, is_super_admin FROM ONLY $role);

                IF ($permission_privileges = $role_privileges) OR ($permission_privileges.is_admin AND $role_privileges.is_super_admin) {
                    RELATE $role -> granted -> $permission;
                } ELSE {
                    THROW 'Not enough privilege!';
                };

                RETURN (SELECT * FROM ONLY $permission LIMIT 1);
                COMMIT TRANSACTION;
                ",
            )
            .bind(("permission_id", permission_id))
            .bind(("role_id", role_id))
            .bind(("user_id", authenticated_ref.sub.to_owned()))
            .await
            .map_err(|e| {
                tracing::error!("Error granting permission: {}", e);
                ExtendedError::new(
                    "Failed to grant permission",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        let permission_response: Option<Permission> =
            grant_permission_query.take(10).map_err(|e| {
                tracing::error!("Failed to grant permission: {}", e);
                ExtendedError::new(
                    "Failed to grant permission",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        match permission_response {
            Some(permission) => {
                let api_response =
                    synthesize_graphql_response(ctx, &permission, Some(authenticated_ref))
                        .ok_or_else(|| {
                            tracing::error!("Failed to synthesize response!");
                            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                .build()
                        })?;

                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to grant permission",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// Revoke a permission from a role
    async fn revoke_permission(
        &self,
        ctx: &Context<'_>,
        permission_id: String,
        role_id: String,
    ) -> Result<GraphQLApiResponse<Permission>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["revoke:permission".into()],
        };

        let authenticated_ref = &authenticated;
        let authorization_constraint_ref = &authorization_constraint;

        let authorized =
            confirm_authorization(db, authenticated_ref, authorization_constraint_ref).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        let mut revoke_permission_query = db
            .query(
                "
                BEGIN TRANSACTION;
                LET $permission = type::record('permission', $permission_id);
                LET $role = type::record('role', $role_id);
                LET $user = type::record('user', $user_id);
                LET $role_creator = (SELECT VALUE created_by FROM ONLY $role LIMIT 1);

                LET $role_is_under_user_org = array::len((SELECT * FROM role WHERE id = $role AND ->is_under->(organization WHERE created_by = $user))) > 0 || array::len((SELECT * FROM role WHERE id = $role AND @.{..}(->is_under->department)->is_under->(organization WHERE created_by = $user))) > 0;
               	LET $role_is_under_user_dep = array::len((SELECT * FROM role WHERE id = $role AND ->is_under->(department WHERE created_by = $user))) > 0 || array::len((SELECT * FROM role WHERE id = $role AND @.{..}(->is_under->department)->is_under->(department WHERE created_by = $user))) > 0;

                IF $role_creator != $user AND !$role_is_under_user_org AND !$role_is_under_user_dep {
                    THROW 'Forbidden!';
                };

                LET $permission_privileges = (SELECT is_admin, is_super_admin FROM ONLY $permission);
                LET $role_privileges = (SELECT is_admin, is_super_admin FROM ONLY $role);

                IF ($permission_privileges = $role_privileges) OR ($permission_privileges.is_admin AND $role_privileges.is_super_admin) {
                    DELETE $role -> granted WHERE out = $permission;
                } ELSE {
                    THROW 'Not enough privilege!';
                };

                RETURN (SELECT * FROM ONLY $permission LIMIT 1);
                COMMIT TRANSACTION;
                ",
            )
            .bind(("permission_id", permission_id))
            .bind(("role_id", role_id))
            .bind(("user_id", authenticated_ref.sub.to_owned()))
            .await
            .map_err(|e| {
                tracing::error!("Error revoking permission: {}", e);
                ExtendedError::new(
                    "Failed to revoke permission",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        let permission_response: Option<Permission> =
            revoke_permission_query.take(11).map_err(|e| {
                tracing::error!("Failed to revoke permission: {}", e);
                ExtendedError::new(
                    "Failed to revoke permission",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        match permission_response {
            Some(permission) => {
                let api_response =
                    synthesize_graphql_response(ctx, &permission, Some(authenticated_ref))
                        .ok_or_else(|| {
                            tracing::error!("Failed to synthesize response!");
                            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                .build()
                        })?;

                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to revoke permission",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// Create a new resource
    async fn create_resource(
        &self,
        ctx: &Context<'_>,
        mut resource_input: ResourceInput,
        resource_metadata: ResourceMetadata,
    ) -> Result<GraphQLApiResponse<Resource>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["write:resource".into()],
        };

        let authenticated_ref = &authenticated;
        let authorization_constraint_ref = &authorization_constraint;

        let authorized =
            confirm_authorization(db, authenticated_ref, authorization_constraint_ref).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        resource_input.created_by = Some(RecordId::new("user", authenticated_ref.sub.clone()));

        let mut create_resource_query = db
            .query(
                "
                BEGIN TRANSACTION;
                LET $resource = (CREATE resource CONTENT $resource_input RETURN AFTER);

                LET $resource_id = (SELECT VALUE id FROM ONLY $resource LIMIT 1);
                IF $resource_metadata.organization_id IS NOT NONE {
                    LET $organization = type::record('organization', $resource_metadata.organization_id);

                    RELATE $resource_id -> is_under -> $organization;
                };

                IF $resource_metadata.department_id IS NOT NONE {
                    LET $department = type::record('department', $resource_metadata.department_id);

                    RELATE $resource_id -> is_under -> $department;
                };

                RETURN $resource;
                COMMIT TRANSACTION;
                ",
            )
            .bind(("resource_input", resource_input))
            .bind(("resource_metadata", resource_metadata))
            .await
            .map_err(|e| {
                tracing::error!("Error creating resource: {}", e);
                ExtendedError::new(
                    "Failed to create resource",
                    StatusCode::BAD_REQUEST.as_str(),
                )
                .build()
            })?;

        let resource_response: Option<Resource> = create_resource_query.take(5).map_err(|e| {
            tracing::error!("Failed to create resource: {}", e);
            ExtendedError::new(
                "Failed to create resource",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()
        })?;

        match resource_response {
            Some(resource) => {
                let api_response =
                    synthesize_graphql_response(ctx, &resource, Some(authenticated_ref))
                        .ok_or_else(|| {
                            tracing::error!("Failed to synthesize response!");
                            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                .build()
                        })?;

                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to create resource",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }

    /// Create a new service account
    async fn create_api_key(
        &self,
        ctx: &Context<'_>,
        mut api_key_input: ApiKeyInput,
        api_key_input_metadata: Option<ApiKeyInputMetadata>,
    ) -> Result<GraphQLApiResponse<String>> {
        let db = ctx.data::<Extension<Arc<Surreal<Client>>>>().map_err(|e| {
            tracing::error!("Error extracting Surreal Client: {:?}", e);
            ExtendedError::new("Server Error", StatusCode::INTERNAL_SERVER_ERROR.as_str()).build()
        })?;

        let authenticated = confirm_authentication(db, ctx).await?;

        let authorization_constraint = AuthorizationConstraint {
            permissions: vec!["write:api_key".into()],
        };

        let authenticated_ref = &authenticated;
        let authorization_constraint_ref = &authorization_constraint;

        let authorized =
            confirm_authorization(db, authenticated_ref, authorization_constraint_ref).await?;

        if !authorized {
            return Err(ExtendedError::new("Forbidden", StatusCode::FORBIDDEN.as_str()).build());
        }

        let mut secret_bytes = [0u8; 32]; // 256-bit
        OsRng.fill_bytes(&mut secret_bytes);

        let secret = BASE64_URL_SAFE_NO_PAD.encode(secret_bytes);
        let secret_ref = &secret;

        let mut prefix_bytes = [0u8; 6]; // 48 bits
        OsRng.fill_bytes(&mut prefix_bytes);

        let prefix = format!("svc_{}", BASE64_URL_SAFE_NO_PAD.encode(prefix_bytes));
        let hashed_secret = bcrypt::hash(secret_ref, bcrypt::DEFAULT_COST).map_err(|e| {
            tracing::error!("Bcrypt Error: {}", e);
            ExtendedError::new("Failed to sign up", StatusCode::BAD_REQUEST.as_str()).build()
        })?;
        let aggregated_api_key = format!("{prefix}.{secret_ref}");

        api_key_input.owner = Some(RecordId::new("user", authenticated_ref.sub.clone()));
        api_key_input.key_prefix = prefix;
        api_key_input.secret_hash = hashed_secret;

        let mut query_result = db
            .query(
                "
                BEGIN TRANSACTION;
                LET $api_key = (CREATE api_key CONTENT $api_key_input RETURN AFTER);
                LET $api_key_id = (SELECT VALUE id FROM $api_key);
                LET $user = type::record('user', $user_id);
                LET $role_id = type::record('role', $api_key_input_metadata.role_id);
                LET $role = (SELECT (->assigned->(role WHERE id = $role_id OR role_name = $current_role_name)) AS role FROM ONLY $user LIMIT 1)['role'][0];
                RELATE $api_key_id -> assigned -> $role;
                RETURN (SELECT * FROM $api_key FETCH owner);
                COMMIT TRANSACTION;
                ",
            )
            .bind(("api_key_input", api_key_input))
            .bind(("api_key_input_metadata", api_key_input_metadata))
            .bind(("user_id", authenticated_ref.sub.clone()))
            .bind(("current_role_name", authenticated_ref.current_role.clone()))
            .await
            .map_err(|e| {
                tracing::error!("Error creating api_key: {}", e);
                ExtendedError::new("Failed to create api_key", StatusCode::BAD_REQUEST.as_str())
                    .build()
            })?;

        let query_response: Option<ApiKey> = query_result.take(7).map_err(|e| {
            tracing::error!("Failed to create api_key: {}", e);
            ExtendedError::new("Failed to create api_key", StatusCode::BAD_REQUEST.as_str()).build()
        })?;

        match query_response {
            Some(_api_key) => {
                let api_response =
                    synthesize_graphql_response(ctx, &aggregated_api_key, Some(authenticated_ref))
                        .ok_or_else(|| {
                            tracing::error!("Failed to synthesize response!");
                            ExtendedError::new("Bad Request", StatusCode::BAD_REQUEST.as_str())
                                .build()
                        })?;

                Ok(api_response.into())
            }
            None => Err(ExtendedError::new(
                "Failed to create permission",
                StatusCode::BAD_REQUEST.as_str(),
            )
            .build()),
        }
    }
}
