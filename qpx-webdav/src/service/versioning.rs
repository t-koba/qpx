//! Versioning (DeltaV) for WebDAV resources.

use super::*;

/// Dead properties a version carries: ACL metadata is policy written only by
/// the ACL method, so version capture and restore leave it untouched.
pub(super) fn versioned_properties(properties: Vec<DeadProperty>) -> Vec<DeadProperty> {
    properties
        .into_iter()
        .filter(|property| !is_acl_property(&property.namespace, &property.name))
        .collect()
}

impl<S: WebDavStore> WebDavService<S> {
    pub(super) fn version_control(&self, resource: &ResourceId) -> Result<Response<Vec<u8>>> {
        if self.store.metadata(resource)?.is_none() {
            return response(StatusCode::NOT_FOUND, Vec::new());
        }
        if self.store.versions(resource)?.is_empty() {
            self.create_version(resource)?;
        }
        response(StatusCode::OK, Vec::new())
    }
    pub(super) fn checkout(
        &self,
        resource: &ResourceId,
        context: &WebDavRequestContext,
    ) -> Result<Response<Vec<u8>>> {
        let Some(subject) = context.subject.as_deref() else {
            return response(StatusCode::FORBIDDEN, Vec::new());
        };
        if self.store.versions(resource)?.is_empty() {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        if self.store.checkout_owner(resource)?.is_some() {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        self.store.set_checkout_owner(resource, Some(subject))?;
        response(StatusCode::OK, Vec::new())
    }
    pub(super) fn checkin(
        &self,
        resource: &ResourceId,
        context: &WebDavRequestContext,
    ) -> Result<Response<Vec<u8>>> {
        let owner = self.store.checkout_owner(resource)?;
        if owner.is_none() || owner.as_deref() != context.subject.as_deref() {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        let version = self.create_version(resource)?;
        self.store.set_checkout_owner(resource, None)?;
        response_with_header(
            StatusCode::CREATED,
            Vec::new(),
            http::header::LOCATION,
            HeaderValue::from_str(&format!("{}/.versions/{version}", resource.as_uri_path()))?,
        )
    }
    pub(super) fn create_version(&self, resource: &ResourceId) -> Result<String> {
        let metadata = self
            .store
            .metadata(resource)?
            .ok_or_else(|| anyhow!("WebDAV version target does not exist"))?;
        if metadata.is_collection {
            return Err(anyhow!("collection versioning is not supported"));
        }
        let version_name = Uuid::new_v4().to_string();
        self.store.put_version(&VersionRecord {
            version_name: version_name.clone(),
            resource: resource.clone(),
            body: self.store.read(resource)?.to_vec(),
            content_type: metadata.content_type,
            properties: versioned_properties(self.store.properties(resource)?),
            created_unix_seconds: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        })?;
        Ok(version_name)
    }
    pub(super) fn update_version(
        &self,
        resource: &ResourceId,
        headers: &Headers,
        merge: bool,
    ) -> Result<Response<Vec<u8>>> {
        let header = if merge { "source" } else { "version-name" };
        let Some(version_name) = headers
            .get(&OrdinaryHeaderName::try_from(header).expect("WebDAV field is ordinary"))
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim_end_matches('/').rsplit('/').next())
        else {
            return response(StatusCode::BAD_REQUEST, Vec::new());
        };
        let Some(version) = self
            .store
            .versions(resource)?
            .into_iter()
            .find(|version| version.version_name == version_name)
        else {
            return response(StatusCode::NOT_FOUND, Vec::new());
        };
        self.store
            .put(resource, &version.body, version.content_type.as_deref())?;
        let names = versioned_properties(self.store.properties(resource)?)
            .into_iter()
            .map(|property| (property.namespace, property.name))
            .collect::<Vec<_>>();
        self.store.remove_properties(resource, &names)?;
        self.store
            .set_properties(resource, &versioned_properties(version.properties))?;
        if merge {
            self.create_version(resource)?;
        }
        response(StatusCode::OK, Vec::new())
    }
    pub(super) fn version_report(&self, resource: &ResourceId) -> Result<Response<Vec<u8>>> {
        let mut xml =
            String::from(r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#);
        for version in self.store.versions(resource)? {
            xml.push_str("<D:response><D:href>");
            xml.push_str(&escape_xml(&format!(
                "{}/.versions/{}",
                resource.as_uri_path(),
                version.version_name
            )));
            xml.push_str("</D:href><D:propstat><D:prop><D:version-name>");
            xml.push_str(&escape_xml(&version.version_name));
            xml.push_str("</D:version-name></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
        }
        xml.push_str("</D:multistatus>");
        multistatus_response(xml)
    }
}
