//! ACL evaluation for WebDAV resources.

use super::*;

pub(super) fn acl_policy(properties: &[DeadProperty]) -> Result<Option<AclPolicy>> {
    properties
        .iter()
        .find(|property| {
            property.namespace == ACL_POLICY_NAMESPACE && property.name == ACL_POLICY_NAME
        })
        .map(|property| serde_json::from_str::<AclPolicy>(&property.value_xml))
        .transpose()
        .map_err(Into::into)
}

/// ACL privilege a method requires on a resource.
pub(super) fn dav_privilege_for_method(method: &Method) -> DavPrivilege {
    match method.as_str() {
        "GET" | "HEAD" | "PROPFIND" | "SEARCH" | "OPTIONS" => DavPrivilege::Read,
        "ACL" => DavPrivilege::WriteAcl,
        _ => DavPrivilege::Write,
    }
}

impl<S: WebDavStore> WebDavService<S> {
    /// The effective ACL policy for `resource`: its own stored policy, or the
    /// nearest ancestor's, so an ACL on a collection protects its members.
    pub(super) fn effective_acl_policy(
        &self,
        resource: &ResourceId,
        properties: &[DeadProperty],
    ) -> Result<Option<AclPolicy>> {
        if let Some(policy) = acl_policy(properties)? {
            return Ok(Some(policy));
        }
        let mut ancestor = resource.parent();
        while let Some(current) = ancestor {
            let properties = self.store.resource_access_context(&current)?.properties;
            if let Some(policy) = acl_policy(&properties)? {
                return Ok(Some(policy));
            }
            ancestor = current.parent();
        }
        Ok(None)
    }
    pub(super) fn acl_allows_properties(
        &self,
        context: &WebDavRequestContext,
        method: &Method,
        resource: &ResourceId,
        properties: &[DeadProperty],
    ) -> Result<bool> {
        self.acl_allows_privilege(
            context,
            dav_privilege_for_method(method),
            resource,
            properties,
        )
    }
    pub(super) fn acl_allows_privilege(
        &self,
        context: &WebDavRequestContext,
        privilege: DavPrivilege,
        resource: &ResourceId,
        properties: &[DeadProperty],
    ) -> Result<bool> {
        let Some(policy) = self.effective_acl_policy(resource, properties)? else {
            return Ok(true);
        };
        Ok(policy.allows(context, privilege))
    }
    pub(super) fn set_acl(&self, resource: &ResourceId, body: &[u8]) -> Result<Response<Vec<u8>>> {
        if self.store.metadata(resource)?.is_none() {
            return response(StatusCode::NOT_FOUND, Vec::new());
        }
        let policy = AclPolicy::parse(body)?;
        self.store.set_properties(
            resource,
            &[
                DeadProperty {
                    namespace: "DAV:".to_owned(),
                    name: "acl".to_owned(),
                    value_xml: String::from_utf8(body.to_vec())?,
                },
                DeadProperty {
                    namespace: ACL_POLICY_NAMESPACE.to_owned(),
                    name: ACL_POLICY_NAME.to_owned(),
                    value_xml: serde_json::to_string(&policy)?,
                },
            ],
        )?;
        response(StatusCode::OK, Vec::new())
    }
}
