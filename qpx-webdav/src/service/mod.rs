//! WebDAV service: request dispatch over a WebDavStore, with the shared XML
//! primitives and response builders its method modules use.

use crate::caldav::{
    CALDAV_NAMESPACE, CALENDAR_MARKER, CalendarInstant, format_datetime, parse_datetime,
    validate_calendar,
};
use crate::metadata::{ACL_POLICY_NAME, ACL_POLICY_NAMESPACE, is_acl_property};
use crate::{
    AclPolicy, BindingAlreadyExists, DavPrivilege, DeadProperty, LockDepth, LockRecord, LockScope,
    ResourceId, VersionRecord, WebDavStore,
};
use anyhow::{Result, anyhow};
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, StatusCode};
use qpx_core::http_message::{Headers, OrdinaryHeaderName, Request, Response};
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

mod authorization;
mod bindings;
mod locking;
mod parse;
mod properties;
mod reports;
mod versioning;

#[cfg(test)]
mod tests;

use parse::{SearchPredicate, parse_basic_search};
use properties::{is_protected_live_property, parse_property_update_allow_empty};

/// Result of the service's authorization hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclDecision {
    /// The request may proceed.
    Allow,
    /// The request is rejected with `403 Forbidden`.
    Deny,
}

/// Identity and policy attributes of the requester, used for ACL
/// evaluation and version checkout ownership.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebDavRequestContext {
    /// Authenticated subject, if the request is authenticated.
    pub subject: Option<String>,
    /// Tenant the subject belongs to.
    pub tenant: Option<String>,
    /// Groups the subject is a member of.
    pub groups: Vec<String>,
    /// Roles assigned to the subject.
    pub roles: Vec<String>,
    /// Entitlements granted to the subject.
    pub entitlements: Vec<String>,
    /// Authentication assurance level reported for the subject.
    pub assurance: Option<String>,
}

type Authorizer = dyn Fn(&WebDavRequestContext, &ResourceId, &Method) -> AclDecision + Send + Sync;

enum PreparedRequest {
    Continue {
        request_resource: ResourceId,
        resolved_resource: Option<ResourceId>,
        content_type: Option<String>,
    },
    Respond(StatusCode),
}

#[derive(Debug)]
struct CachedResourcePath {
    path: Arc<str>,
    resource: ResourceId,
}

/// WebDAV/CalDAV request service that dispatches methods over a [`WebDavStore`].
pub struct WebDavService<S> {
    store: Arc<S>,
    resource_path_cache: ArcSwapOption<CachedResourcePath>,
    authorizer: Arc<Authorizer>,
    max_depth: usize,
    max_multistatus_entries: usize,
    max_lock_timeout_seconds: u64,
}

fn parse_depth(headers: &Headers, max_depth: usize) -> Result<usize> {
    match headers
        .get(&OrdinaryHeaderName::try_from("depth").expect("WebDAV field is ordinary"))
        .and_then(|value| value.to_str().ok())
    {
        None | Some("infinity") => Ok(max_depth),
        Some("0") => Ok(0),
        Some("1") => Ok(1),
        Some(_) => Err(anyhow!("invalid WebDAV Depth header")),
    }
}

impl<S: WebDavStore> WebDavService<S> {
    /// Creates a service over `store` with an allow-all authorizer and the
    /// default depth, multistatus, and lock-timeout limits.
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            resource_path_cache: ArcSwapOption::empty(),
            authorizer: Arc::new(|_, _, _| AclDecision::Allow),
            max_depth: 32,
            max_multistatus_entries: 10_000,
            max_lock_timeout_seconds: 86_400,
        }
    }
    /// Replaces the authorization hook evaluated before every method; the
    /// default hook allows all requests.
    pub fn with_authorizer(
        mut self,
        authorizer: impl Fn(&WebDavRequestContext, &ResourceId, &Method) -> AclDecision
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.authorizer = Arc::new(authorizer);
        self
    }
    /// Sets the maximum traversal depth, multistatus entry count, and lock
    /// timeout in seconds; all three must be greater than zero.
    pub fn with_limits(
        mut self,
        max_depth: usize,
        max_multistatus_entries: usize,
        max_lock_timeout_seconds: u64,
    ) -> Result<Self> {
        if max_depth == 0 || max_multistatus_entries == 0 || max_lock_timeout_seconds == 0 {
            return Err(anyhow!("WebDAV limits must be greater than zero"));
        }
        self.max_depth = max_depth;
        self.max_multistatus_entries = max_multistatus_entries;
        self.max_lock_timeout_seconds = max_lock_timeout_seconds;
        Ok(self)
    }
    /// Handles `request` for the resource named by the request target and
    /// returns the full response body.
    ///
    /// Fails on malformed resource paths, XML errors, or storage errors.
    pub fn handle(
        &self,
        request: Request<Vec<u8>>,
        context: &WebDavRequestContext,
    ) -> Result<Response<Vec<u8>>> {
        let prepared = self.prepare_request(&request, context, None)?;
        self.handle_prepared(request, context, prepared)
    }
    /// Handles `request` for an already-resolved `request_resource` and
    /// returns the response body as shared bytes without exposing a file
    /// region.
    pub fn handle_bytes_for_resource(
        &self,
        request: Request<Vec<u8>>,
        context: &WebDavRequestContext,
        request_resource: ResourceId,
    ) -> Result<Response<Bytes>> {
        let prepared = self.prepare_request(&request, context, Some(request_resource))?;
        self.handle_prepared_bytes(request, context, prepared, false)
    }
    /// Like [`Self::handle_bytes_for_resource`], but GET responses may carry
    /// a [`crate::ResourceFileRegion`] extension for zero-copy file output
    /// when the store supports it.
    pub fn handle_bytes_for_resource_file_backed(
        &self,
        request: Request<Vec<u8>>,
        context: &WebDavRequestContext,
        request_resource: ResourceId,
    ) -> Result<Response<Bytes>> {
        let prepared = self.prepare_request(&request, context, Some(request_resource))?;
        self.handle_prepared_bytes(request, context, prepared, true)
    }
    /// Parses a request path into a [`ResourceId`], caching the most recently
    /// used path.
    pub fn resource_for_path(&self, path: &str) -> Result<ResourceId> {
        if let Some(cached) = self.resource_path_cache.load_full()
            && cached.path.as_ref() == path
        {
            return Ok(cached.resource.clone());
        }
        let resource = ResourceId::parse(path)?;
        self.resource_path_cache
            .store(Some(Arc::new(CachedResourcePath {
                path: Arc::from(path),
                resource: resource.clone(),
            })));
        Ok(resource)
    }
    fn handle_prepared_bytes(
        &self,
        request: Request<Vec<u8>>,
        context: &WebDavRequestContext,
        prepared: PreparedRequest,
        file_backed: bool,
    ) -> Result<Response<Bytes>> {
        match prepared {
            PreparedRequest::Respond(status) => response_bytes(status, Bytes::new()),
            PreparedRequest::Continue {
                request_resource,
                resolved_resource,
                content_type,
            } if matches!(request.method().as_str(), "GET" | "HEAD") => {
                let resource = resolved_resource.as_ref().unwrap_or(&request_resource);
                self.get_bytes(
                    resource,
                    request.method() == Method::HEAD,
                    content_type,
                    file_backed,
                )
            }
            prepared => self
                .handle_prepared(request, context, prepared)
                .map(|response| response.map_body(Bytes::from)),
        }
    }
    fn prepare_request(
        &self,
        request: &Request<Vec<u8>>,
        context: &WebDavRequestContext,
        request_resource: Option<ResourceId>,
    ) -> Result<PreparedRequest> {
        let request_resource = match request_resource {
            Some(resource) => resource,
            None => self.resource_for_path(request.uri().path())?,
        };
        let access = self.store.resource_access_context(&request_resource)?;
        let resolved_resource = access.resolved_resource;
        let resource = resolved_resource.as_ref().unwrap_or(&request_resource);
        if (self.authorizer)(context, resource, request.method()) == AclDecision::Deny {
            return Ok(PreparedRequest::Respond(StatusCode::FORBIDDEN));
        }
        if !self.acl_allows_properties(context, request.method(), resource, &access.properties)? {
            return Ok(PreparedRequest::Respond(StatusCode::FORBIDDEN));
        }
        if matches!(
            request.method().as_str(),
            "PUT" | "DELETE" | "PROPPATCH" | "ACL" | "MOVE"
        ) && !self.store.versions(resource)?.is_empty()
        {
            let checkout = self.store.checkout_owner(resource)?;
            let checked_out = matches!(
                (context.subject.as_deref(), checkout.as_deref()),
                (Some(subject), Some(owner)) if subject == owner
            );
            if !checked_out {
                return Ok(PreparedRequest::Respond(StatusCode::CONFLICT));
            }
        }
        Ok(PreparedRequest::Continue {
            request_resource,
            resolved_resource,
            content_type: access.content_type,
        })
    }
    fn handle_prepared(
        &self,
        request: Request<Vec<u8>>,
        context: &WebDavRequestContext,
        prepared: PreparedRequest,
    ) -> Result<Response<Vec<u8>>> {
        let (request_resource, resolved_resource) = match prepared {
            PreparedRequest::Continue {
                request_resource,
                resolved_resource,
                ..
            } => (request_resource, resolved_resource),
            PreparedRequest::Respond(status) => return response(status, Vec::new()),
        };
        let resource = resolved_resource.unwrap_or_else(|| request_resource.clone());
        match request.method().as_str() {
            "OPTIONS" => self.options(),
            "GET" => self.get(&resource, false),
            "HEAD" => self.get(&resource, true),
            "PUT" => self.put(&resource, request.headers(), request.body()),
            "DELETE" => self.delete(&resource, request.headers()),
            "MKCOL" => self.mkcol(&resource, request.headers(), request.body()),
            "MKCALENDAR" => self.mkcalendar(&resource, request.headers(), request.body()),
            "PROPFIND" => self.propfind(context, &resource, request.headers(), request.body()),
            "PROPPATCH" => self.proppatch(&resource, request.headers(), request.body()),
            "LOCK" => self.lock(&resource, request.headers(), request.body()),
            "UNLOCK" => self.unlock(&resource, request.headers()),
            "COPY" => self.copy_or_move(context, &resource, request.headers(), false),
            "MOVE" => self.copy_or_move(context, &resource, request.headers(), true),
            "SEARCH" => self.search(context, &resource, request.body()),
            "ACL" => self.set_acl(&resource, request.body()),
            "VERSION-CONTROL" => self.version_control(&resource),
            "CHECKOUT" => self.checkout(&resource, context),
            "CHECKIN" => self.checkin(&resource, context),
            "UPDATE" => self.update_version(&resource, request.headers(), false),
            "MERGE" => self.update_version(&resource, request.headers(), true),
            "REPORT" => self.report(context, &resource, request.body()),
            "BIND" => self.bind(&request_resource, request.body(), false),
            "REBIND" => self.bind(&request_resource, request.body(), true),
            "UNBIND" => self.unbind(&request_resource, request.body()),
            _ => response(StatusCode::METHOD_NOT_ALLOWED, Vec::new()),
        }
    }
    fn options(&self) -> Result<Response<Vec<u8>>> {
        let mut response = response(StatusCode::NO_CONTENT, Vec::new())?;
        append_header(
            &mut response,
            HeaderName::try_from("dav")?,
            HeaderValue::from_static(
                "1, 2, access-control, calendar-access, extended-mkcol, version-control, checkout-in-place, bind",
            ),
        )?;
        append_header(
            &mut response,
            HeaderName::try_from("dasl")?,
            HeaderValue::from_static("<DAV:basicsearch>"),
        )?;
        append_header(
            &mut response,
            http::header::ALLOW,
            HeaderValue::from_static(
                "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MKCALENDAR, PROPFIND, PROPPATCH, LOCK, UNLOCK, COPY, MOVE, SEARCH, ACL, VERSION-CONTROL, CHECKOUT, CHECKIN, UPDATE, MERGE, REPORT, BIND, UNBIND, REBIND",
            ),
        )?;
        Ok(response)
    }
    fn get(&self, resource: &ResourceId, head: bool) -> Result<Response<Vec<u8>>> {
        self.get_bytes(resource, head, self.store.content_type(resource)?, false)
            .map(|response| response.map_body(|body| body.to_vec()))
    }
    fn get_bytes(
        &self,
        resource: &ResourceId,
        head: bool,
        content_type: Option<String>,
        file_backed: bool,
    ) -> Result<Response<Bytes>> {
        let loaded = if head {
            self.store
                .metadata(resource)?
                .map(|metadata| -> Result<crate::ResourceRead> {
                    let etag = http::HeaderValue::from_str(&metadata.etag)?;
                    Ok(crate::ResourceRead {
                        metadata: Arc::new(metadata),
                        etag,
                        body: Bytes::new(),
                        file: None,
                    })
                })
                .transpose()?
        } else {
            if file_backed {
                self.store
                    .read_with_metadata_and_content_type_file_backed(resource, content_type)?
            } else {
                self.store
                    .read_with_metadata_and_content_type(resource, content_type)?
            }
        };
        let Some(read) = loaded else {
            return response_bytes(StatusCode::NOT_FOUND, Bytes::new());
        };
        if read.metadata.is_collection {
            return response_bytes(StatusCode::METHOD_NOT_ALLOWED, Bytes::new());
        }
        let mut response = Response::new(read.body);
        *response.status_mut() = StatusCode::OK;
        response
            .headers_mut()
            .set_content_length(read.metadata.content_length);
        append_header(&mut response, http::header::ETAG, read.etag)?;
        if let Some(content_type) = &read.metadata.content_type {
            append_header(
                &mut response,
                http::header::CONTENT_TYPE,
                HeaderValue::from_str(content_type)?,
            )?;
        }
        let file_region = read.file.map(|file| crate::ResourceFileRegion {
            file,
            offset: 0,
            len: read.metadata.content_length,
        });
        if !head && let Some(file_region) = file_region {
            response.extensions_mut().insert(file_region);
        }
        Ok(response)
    }
    fn put(
        &self,
        resource: &ResourceId,
        headers: &Headers,
        body: &[u8],
    ) -> Result<Response<Vec<u8>>> {
        if !self.parent_collection_exists(resource)? {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        if let Some(status) = self.lock_failure_status(resource, headers)? {
            return response(status, Vec::new());
        }
        if self.is_calendar_collection_parent(resource)? {
            let content_type = headers
                .get(
                    &OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE)
                        .expect("WebDAV field is ordinary"),
                )
                .and_then(|value| value.to_str().ok())
                .map(|value| value.split(';').next().unwrap_or(value).trim());
            if content_type != Some("text/calendar") {
                return response(StatusCode::UNSUPPORTED_MEDIA_TYPE, Vec::new());
            }
            validate_calendar(body)?;
        }
        let created = self.store.put(
            resource,
            body,
            headers
                .get(
                    &OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE)
                        .expect("WebDAV field is ordinary"),
                )
                .and_then(|value| value.to_str().ok()),
        )?;
        response(
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::NO_CONTENT
            },
            Vec::new(),
        )
    }
    fn delete(&self, resource: &ResourceId, headers: &Headers) -> Result<Response<Vec<u8>>> {
        if self.store.metadata(resource)?.is_none() {
            return response(StatusCode::NOT_FOUND, Vec::new());
        }
        if let Some(status) = self.lock_failure_status(resource, headers)? {
            return response(status, Vec::new());
        }
        self.store.delete(resource)?;
        self.store.remove_resource_metadata(resource)?;
        response(StatusCode::NO_CONTENT, Vec::new())
    }
    fn mkcol(
        &self,
        resource: &ResourceId,
        headers: &Headers,
        body: &[u8],
    ) -> Result<Response<Vec<u8>>> {
        if !self.parent_collection_exists(resource)? {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        if let Some(status) = self.lock_failure_status(resource, headers)? {
            return response(status, Vec::new());
        }
        if self.store.metadata(resource)?.is_some() {
            return response(StatusCode::METHOD_NOT_ALLOWED, Vec::new());
        }
        let properties = if body.is_empty() {
            Vec::new()
        } else {
            let content_type = headers
                .get(
                    &OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE)
                        .expect("WebDAV field is ordinary"),
                )
                .and_then(|value| value.to_str().ok())
                .map(|value| value.split(';').next().unwrap_or(value).trim());
            if !matches!(content_type, Some("application/xml" | "text/xml")) {
                return response(StatusCode::UNSUPPORTED_MEDIA_TYPE, Vec::new());
            }
            let patch = parse_property_update_allow_empty(body)?;
            if !patch.remove.is_empty() || patch.set.iter().any(is_protected_live_property) {
                return response(StatusCode::FORBIDDEN, Vec::new());
            }
            patch.set
        };
        self.store.create_collection(resource)?;
        if !properties.is_empty()
            && let Err(error) = self.store.set_properties(resource, &properties)
        {
            self.store.delete(resource)?;
            return Err(error);
        }
        response(StatusCode::CREATED, Vec::new())
    }
    fn mkcalendar(
        &self,
        resource: &ResourceId,
        headers: &Headers,
        body: &[u8],
    ) -> Result<Response<Vec<u8>>> {
        if !self.parent_collection_exists(resource)? {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        if self.store.metadata(resource)?.is_some() {
            return response(StatusCode::METHOD_NOT_ALLOWED, Vec::new());
        }
        let mut properties = Vec::new();
        if !body.is_empty() {
            let content_type = headers
                .get(
                    &OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE)
                        .expect("WebDAV field is ordinary"),
                )
                .and_then(|value| value.to_str().ok())
                .map(|value| value.split(';').next().unwrap_or(value).trim());
            if !matches!(content_type, Some("application/xml" | "text/xml")) {
                return response(StatusCode::UNSUPPORTED_MEDIA_TYPE, Vec::new());
            }
            let patch = parse_property_update_allow_empty(body)?;
            if !patch.remove.is_empty() || patch.set.iter().any(is_protected_live_property) {
                return response(StatusCode::FORBIDDEN, Vec::new());
            }
            properties = patch.set;
        }
        self.store.create_collection(resource)?;
        properties.push(DeadProperty {
            namespace: CALDAV_NAMESPACE.to_owned(),
            name: CALENDAR_MARKER.to_owned(),
            value_xml: "true".to_owned(),
        });
        if let Err(error) = self.store.set_properties(resource, &properties) {
            self.store.delete(resource)?;
            return Err(error);
        }
        response(StatusCode::CREATED, Vec::new())
    }
    fn is_calendar_collection_parent(&self, resource: &ResourceId) -> Result<bool> {
        let Some(parent) = resource.parent() else {
            return Ok(false);
        };
        Ok(self.store.properties(&parent)?.iter().any(|property| {
            property.namespace == CALDAV_NAMESPACE && property.name == CALENDAR_MARKER
        }))
    }
    fn parent_collection_exists(&self, resource: &ResourceId) -> Result<bool> {
        let Some(parent) = resource.parent() else {
            return Ok(false);
        };
        Ok(self
            .store
            .metadata(&parent)?
            .is_some_and(|metadata| metadata.is_collection))
    }
    fn propfind(
        &self,
        context: &WebDavRequestContext,
        resource: &ResourceId,
        headers: &Headers,
        body: &[u8],
    ) -> Result<Response<Vec<u8>>> {
        if !body.is_empty() && validate_propfind_body(body).is_err() {
            return response(StatusCode::BAD_REQUEST, Vec::new());
        }
        let depth = parse_depth(headers, self.max_depth)?;
        if self.store.metadata(resource)?.is_none() {
            return response(StatusCode::NOT_FOUND, Vec::new());
        }
        let mut resources = vec![resource.clone()];
        self.collect_descendants(resource, depth, &mut resources)?;
        if resources.len() > self.max_multistatus_entries {
            return response(StatusCode::INSUFFICIENT_STORAGE, Vec::new());
        }
        self.multistatus_resources(context, resources)
    }
    fn multistatus_resources(
        &self,
        context: &WebDavRequestContext,
        resources: impl IntoIterator<Item = ResourceId>,
    ) -> Result<Response<Vec<u8>>> {
        let mut xml =
            String::from(r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#);
        for resource in resources {
            let resolved = self.store.resolve_binding(&resource)?;
            let Some(metadata) = self.store.metadata(&resolved)? else {
                continue;
            };
            let properties = self.store.properties(&resolved)?;
            if !self.acl_allows_properties(context, &Method::GET, &resolved, &properties)? {
                continue;
            }
            let is_calendar = properties.iter().any(|property| {
                property.namespace == CALDAV_NAMESPACE && property.name == CALENDAR_MARKER
            });
            let mut href = resource.as_uri_path();
            if metadata.is_collection && !href.ends_with('/') {
                href.push('/');
            }
            xml.push_str("<D:response><D:href>");
            xml.push_str(&escape_xml(&href));
            xml.push_str("</D:href><D:propstat><D:prop>");
            if metadata.is_collection {
                xml.push_str("<D:resourcetype><D:collection/>");
                if is_calendar {
                    xml.push_str("<C:calendar xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>");
                }
                xml.push_str("</D:resourcetype>");
                xml.push_str("<D:current-user-principal><D:href>");
                xml.push_str(&escape_xml(&href));
                xml.push_str("</D:href></D:current-user-principal>");
                xml.push_str(
                    "<C:calendar-home-set xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:href>",
                );
                xml.push_str(&escape_xml(&href));
                xml.push_str("</D:href></C:calendar-home-set>");
            } else {
                xml.push_str("<D:resourcetype/>");
            }
            xml.push_str("<D:getetag>");
            xml.push_str(&escape_xml(&metadata.etag));
            xml.push_str("</D:getetag><D:getcontentlength>");
            xml.push_str(&metadata.content_length.to_string());
            xml.push_str("</D:getcontentlength>");
            for property in properties {
                if property.namespace == ACL_POLICY_NAMESPACE && property.name == ACL_POLICY_NAME
                    || property.namespace == CALDAV_NAMESPACE && property.name == CALENDAR_MARKER
                {
                    continue;
                }
                if !is_xml_local_name(&property.name) {
                    return Err(anyhow!(
                        "WebDAV property name is not a valid XML local name"
                    ));
                }
                if property.namespace.is_empty() {
                    xml.push('<');
                    xml.push_str(&property.name);
                    xml.push('>');
                } else {
                    xml.push_str("<Q:");
                    xml.push_str(&property.name);
                    xml.push_str(" xmlns:Q=\"");
                    xml.push_str(&escape_xml(&property.namespace));
                    xml.push_str("\">");
                }
                xml.push_str(&escape_xml(&property.value_xml));
                xml.push_str(if property.namespace.is_empty() {
                    "</"
                } else {
                    "</Q:"
                });
                xml.push_str(&property.name);
                xml.push('>');
            }
            xml.push_str("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
        }
        xml.push_str("</D:multistatus>");
        multistatus_response(xml)
    }
    fn search(
        &self,
        context: &WebDavRequestContext,
        request_resource: &ResourceId,
        body: &[u8],
    ) -> Result<Response<Vec<u8>>> {
        let query = parse_basic_search(body, self.max_depth)?;
        if !request_resource.is_ancestor_or_same(&query.scope) {
            return response(StatusCode::FORBIDDEN, Vec::new());
        }
        if self.store.metadata(&query.scope)?.is_none() {
            return response(StatusCode::NOT_FOUND, Vec::new());
        }
        let mut resources = vec![query.scope.clone()];
        self.collect_descendants(&query.scope, query.depth, &mut resources)?;
        if resources.len() > self.max_multistatus_entries {
            return response(StatusCode::INSUFFICIENT_STORAGE, Vec::new());
        }
        let mut matches = Vec::new();
        for resource in resources {
            if self.search_matches(&resource, &query.predicate)? {
                matches.push(resource);
            }
        }
        self.multistatus_resources(context, matches)
    }
    fn search_matches(&self, resource: &ResourceId, predicate: &SearchPredicate) -> Result<bool> {
        let Some(metadata) = self.store.metadata(resource)? else {
            return Ok(false);
        };
        match predicate {
            SearchPredicate::All => Ok(true),
            SearchPredicate::IsCollection => Ok(metadata.is_collection),
            SearchPredicate::Contains(needle) => {
                if metadata.is_collection {
                    return Ok(false);
                }
                let body = self.store.read(resource)?;
                Ok(String::from_utf8_lossy(&body).contains(needle))
            }
            SearchPredicate::PropertyEquals {
                namespace,
                name,
                value,
            } => {
                let live_value = match (namespace.as_str(), name.as_str()) {
                    ("DAV:", "getetag") => Some(metadata.etag),
                    ("DAV:", "getcontentlength") => Some(metadata.content_length.to_string()),
                    ("DAV:", "resourcetype") if metadata.is_collection => {
                        Some("collection".to_owned())
                    }
                    _ => None,
                };
                if live_value.as_deref() == Some(value) {
                    return Ok(true);
                }
                Ok(self.store.properties(resource)?.iter().any(|property| {
                    property.namespace == *namespace
                        && property.name == *name
                        && property.value_xml == *value
                }))
            }
        }
    }
    fn collect_descendants(
        &self,
        resource: &ResourceId,
        remaining_depth: usize,
        resources: &mut Vec<ResourceId>,
    ) -> Result<()> {
        if remaining_depth == 0 {
            return Ok(());
        }
        for child in self.store.children(resource)? {
            resources.push(child.clone());
            if resources.len() > self.max_multistatus_entries {
                return Ok(());
            }
            self.collect_descendants(&child, remaining_depth - 1, resources)?;
        }
        for binding in self.store.child_bindings(resource)? {
            resources.push(binding);
            if resources.len() > self.max_multistatus_entries {
                return Ok(());
            }
        }
        Ok(())
    }
}

pub(super) fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub(super) fn response(status: StatusCode, body: Vec<u8>) -> Result<Response<Vec<u8>>> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    Ok(response)
}

pub(super) fn response_bytes(status: StatusCode, body: Bytes) -> Result<Response<Bytes>> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    Ok(response)
}

pub(super) fn multistatus_response(xml: String) -> Result<Response<Vec<u8>>> {
    response_with_header(
        StatusCode::MULTI_STATUS,
        xml.into_bytes(),
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    )
}

pub(super) fn response_with_header<B>(
    status: StatusCode,
    body: B,
    name: HeaderName,
    value: HeaderValue,
) -> Result<Response<B>> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    append_header(&mut response, name, value)?;
    Ok(response)
}

pub(super) fn append_header<B>(
    response: &mut Response<B>,
    name: HeaderName,
    value: HeaderValue,
) -> Result<()> {
    response
        .headers_mut()
        .append(OrdinaryHeaderName::try_from(name)?, value);
    Ok(())
}

pub(super) fn reject_unsafe_xml(body: &[u8]) -> Result<()> {
    if body.len() > 64 * 1024 {
        return Err(anyhow!("WebDAV XML body exceeds 64 KiB"));
    }
    let upper = String::from_utf8_lossy(body).to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(anyhow!("WebDAV XML entity declarations are forbidden"));
    }
    Ok(())
}
pub(super) fn validate_propfind_body(body: &[u8]) -> Result<()> {
    reject_unsafe_xml(body)?;
    let mut reader = NsReader::from_reader(body);
    let mut root = None::<(String, String)>;
    let mut depth = 0usize;
    loop {
        let (resolution, event) = reader.read_resolved_event()?;
        match event {
            Event::Start(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                if root.is_none() {
                    root = Some((namespace, name));
                }
                depth += 1;
            }
            Event::Empty(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                if root.is_none() {
                    root = Some((namespace, name));
                }
            }
            Event::End(_) => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| anyhow!("PROPFIND XML nesting is invalid"))?
            }
            Event::DocType(_) => return Err(anyhow!("WebDAV XML document types are forbidden")),
            Event::Eof => break,
            Event::Decl(_)
            | Event::PI(_)
            | Event::Comment(_)
            | Event::GeneralRef(_)
            | Event::Text(_)
            | Event::CData(_) => {}
        }
    }
    if depth != 0
        || !matches!(root.as_ref(), Some((namespace, name)) if namespace == "DAV:" && name == "propfind")
    {
        return Err(anyhow!("PROPFIND XML root is invalid"));
    }
    Ok(())
}
pub(super) fn xml_attribute(element: &BytesStart<'_>, name: &[u8]) -> Result<Option<String>> {
    for attribute in element.attributes() {
        let attribute = attribute?;
        if attribute.key.local_name().as_ref() == name {
            return Ok(Some(
                attribute
                    .normalized_value(XmlVersion::Implicit1_0)?
                    .into_owned(),
            ));
        }
    }
    Ok(None)
}
pub(super) fn resolved_namespace(resolution: ResolveResult<'_>) -> Result<String> {
    match resolution {
        ResolveResult::Bound(namespace) => Ok(std::str::from_utf8(namespace.as_ref())?.to_string()),
        ResolveResult::Unbound => Ok(String::new()),
        ResolveResult::Unknown(prefix) => Err(anyhow!(
            "WebDAV XML namespace prefix is not bound: {}",
            String::from_utf8_lossy(prefix.as_ref())
        )),
    }
}
pub(super) fn is_xml_local_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}
