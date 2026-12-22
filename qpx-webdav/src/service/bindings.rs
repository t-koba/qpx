//! BIND/UNBIND and COPY/MOVE handling.

use super::*;

pub(super) struct BindingRequest {
    segment: String,
    href: Option<String>,
}

pub(super) fn parse_binding_request(body: &[u8], expected_root: &str) -> Result<BindingRequest> {
    reject_unsafe_xml(body)?;
    let mut reader = NsReader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut stack = Vec::new();
    let mut root = None;
    let mut segment = None;
    let mut href = None;
    loop {
        let (resolution, event) = reader.read_resolved_event()?;
        match event {
            Event::Start(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                if namespace != "DAV:" {
                    return Err(anyhow!("WebDAV binding elements must use DAV: namespace"));
                }
                if stack.is_empty() {
                    root = Some(name.clone());
                }
                stack.push(name);
            }
            Event::Text(text) => {
                let value = text.decode()?.trim().to_owned();
                match stack.last().map(String::as_str) {
                    Some("segment") => segment = Some(value),
                    Some("href") => href = Some(value),
                    _ if !value.is_empty() => {
                        return Err(anyhow!("unexpected WebDAV binding text"));
                    }
                    _ => {}
                }
            }
            Event::CData(text) => {
                let value = text.decode()?.trim().to_owned();
                match stack.last().map(String::as_str) {
                    Some("segment") => segment = Some(value),
                    Some("href") => href = Some(value),
                    _ if !value.is_empty() => {
                        return Err(anyhow!("unexpected WebDAV binding text"));
                    }
                    _ => {}
                }
            }
            Event::End(_) => {
                stack.pop();
            }
            Event::Empty(_) => return Err(anyhow!("WebDAV binding element must not be empty")),
            Event::DocType(_) => return Err(anyhow!("WebDAV XML document types are forbidden")),
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) | Event::GeneralRef(_) => {}
        }
    }
    if root.as_deref() != Some(expected_root) || !stack.is_empty() {
        return Err(anyhow!("WebDAV binding request root is invalid"));
    }
    let segment = segment.ok_or_else(|| anyhow!("WebDAV binding segment is required"))?;
    if segment.is_empty()
        || matches!(segment.as_str(), "." | "..")
        || segment.contains('/')
        || segment.contains('\\')
        || segment.chars().any(char::is_control)
    {
        return Err(anyhow!("WebDAV binding segment is invalid"));
    }
    Ok(BindingRequest { segment, href })
}

pub(super) fn binding_child(collection: &ResourceId, segment: &str) -> Result<ResourceId> {
    ResourceId::from_literal(&format!(
        "{}/{}",
        collection.as_str().trim_end_matches('/'),
        segment
    ))
}

impl<S: WebDavStore> WebDavService<S> {
    pub(super) fn bind(
        &self,
        collection: &ResourceId,
        body: &[u8],
        replace: bool,
    ) -> Result<Response<Vec<u8>>> {
        let request = parse_binding_request(body, if replace { "rebind" } else { "bind" })?;
        let href = request
            .href
            .ok_or_else(|| anyhow!("WebDAV binding href is required"))?;
        let href_path = href
            .parse::<http::Uri>()
            .ok()
            .map(|uri| uri.path().to_owned())
            .unwrap_or(href);
        let target = self
            .store
            .resolve_binding(&ResourceId::parse(&href_path)?)?;
        if self.store.metadata(&target)?.is_none() {
            return response(StatusCode::NOT_FOUND, Vec::new());
        }
        let alias = binding_child(collection, &request.segment)?;
        match self.store.put_binding(&alias, &target, replace) {
            Ok(()) => response(StatusCode::CREATED, Vec::new()),
            Err(error) if error.downcast_ref::<BindingAlreadyExists>().is_some() => {
                response(StatusCode::PRECONDITION_FAILED, Vec::new())
            }
            Err(error) => Err(error),
        }
    }
    pub(super) fn unbind(&self, collection: &ResourceId, body: &[u8]) -> Result<Response<Vec<u8>>> {
        let request = parse_binding_request(body, "unbind")?;
        let alias = binding_child(collection, &request.segment)?;
        if !self.store.remove_binding(&alias)? {
            return response(StatusCode::NOT_FOUND, Vec::new());
        }
        response(StatusCode::NO_CONTENT, Vec::new())
    }
    pub(super) fn copy_or_move(
        &self,
        context: &WebDavRequestContext,
        source: &ResourceId,
        headers: &Headers,
        move_resource: bool,
    ) -> Result<Response<Vec<u8>>> {
        let Some(destination) = headers
            .get(&OrdinaryHeaderName::try_from("destination").expect("WebDAV field is ordinary"))
            .and_then(|value| value.to_str().ok())
        else {
            return response(StatusCode::BAD_REQUEST, Vec::new());
        };
        let destination_uri = destination
            .parse::<http::Uri>()
            .map_err(|_| anyhow!("WebDAV Destination is not a valid URI"))?;
        let destination = ResourceId::parse(destination_uri.path())?;
        let destination_access = self.store.resource_access_context(&destination)?;
        if !self.acl_allows_properties(
            context,
            &Method::PUT,
            &destination,
            &destination_access.properties,
        )? {
            return response(StatusCode::FORBIDDEN, Vec::new());
        }
        // A copy or move carries the source's ACL metadata; writing an ACL
        // requires WriteAcl at the destination, not just Write.
        let source_has_acl = self
            .store
            .properties(source)?
            .iter()
            .any(|property| is_acl_property(&property.namespace, &property.name));
        if source_has_acl
            && !self.acl_allows_privilege(
                context,
                DavPrivilege::WriteAcl,
                &destination,
                &destination_access.properties,
            )?
        {
            return response(StatusCode::FORBIDDEN, Vec::new());
        }
        let overwrite = match headers
            .get(&OrdinaryHeaderName::try_from("overwrite").expect("WebDAV field is ordinary"))
            .and_then(|value| value.to_str().ok())
        {
            None | Some("T" | "t") => true,
            Some("F" | "f") => false,
            Some(_) => return response(StatusCode::BAD_REQUEST, Vec::new()),
        };
        let Some(source_metadata) = self.store.metadata(source)? else {
            return response(StatusCode::NOT_FOUND, Vec::new());
        };
        if source.is_ancestor_or_same(&destination) || destination.is_ancestor_or_same(source) {
            return response(StatusCode::FORBIDDEN, Vec::new());
        }
        if !self.parent_collection_exists(&destination)? {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        let destination_exists = self.store.metadata(&destination)?.is_some();
        if destination_exists && !overwrite {
            return response(StatusCode::PRECONDITION_FAILED, Vec::new());
        }
        let depth = headers
            .get(&OrdinaryHeaderName::try_from("depth").expect("WebDAV field is ordinary"))
            .and_then(|value| value.to_str().ok())
            .unwrap_or("infinity");
        if (move_resource && depth != "infinity") || !matches!(depth, "0" | "infinity") {
            return response(StatusCode::BAD_REQUEST, Vec::new());
        }
        let created = !destination_exists;
        if let Some(status) = self.lock_failure_status(&destination, headers)? {
            return response(status, Vec::new());
        }
        if move_resource && let Some(status) = self.lock_failure_status(source, headers)? {
            return response(status, Vec::new());
        }
        if move_resource {
            self.store.move_resource(source, &destination, overwrite)?;
            if let Err(error) = self.store.move_resource_metadata(source, &destination) {
                let _ = self.store.move_resource(&destination, source, true);
                return Err(error);
            }
        } else if source_metadata.is_collection && depth == "0" {
            // A depth-0 copy replaces the destination collection but keeps the
            // destination's ACL unless the source carries its own.
            let destination_acl = if destination_exists && !source_has_acl {
                self.store
                    .properties(&destination)?
                    .into_iter()
                    .filter(|property| is_acl_property(&property.namespace, &property.name))
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            if destination_exists {
                self.store.delete(&destination)?;
                self.store.remove_resource_metadata(&destination)?;
            }
            self.store.create_collection(&destination)?;
            if let Err(error) = self.store.copy_resource_metadata(source, &destination) {
                let _ = self.store.delete(&destination);
                return Err(error);
            }
            if !destination_acl.is_empty()
                && let Err(error) = self.store.set_properties(&destination, &destination_acl)
            {
                let _ = self.store.delete(&destination);
                return Err(error);
            }
        } else {
            self.store.copy(source, &destination, overwrite)?;
            if let Err(error) = self.store.copy_resource_metadata(source, &destination) {
                let _ = self.store.delete(&destination);
                return Err(error);
            }
        }
        response(
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::NO_CONTENT
            },
            Vec::new(),
        )
    }
}
