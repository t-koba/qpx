//! PROPPATCH property updates and property XML responses.

use super::*;

#[derive(Default)]
pub(super) struct PropertyPatch {
    pub(super) set: Vec<DeadProperty>,
    pub(super) remove: Vec<(String, String)>,
}

#[derive(Clone, Copy)]
pub(super) enum PropertyPatchMode {
    Set,
    Remove,
}

pub(super) struct PendingProperty {
    namespace: String,
    name: String,
    value: String,
    stack_depth: usize,
    mode: PropertyPatchMode,
}

pub(super) fn parse_property_update(body: &[u8]) -> Result<PropertyPatch> {
    parse_property_update_inner(body, false)
}

pub(super) fn parse_property_update_allow_empty(body: &[u8]) -> Result<PropertyPatch> {
    parse_property_update_inner(body, true)
}

pub(super) fn parse_property_update_inner(body: &[u8], allow_empty: bool) -> Result<PropertyPatch> {
    reject_unsafe_xml(body)?;
    let document = std::str::from_utf8(body)?;
    let mut reader = NsReader::from_str(document);
    reader.config_mut().trim_text(true);
    let mut stack = Vec::<(String, String)>::new();
    let mut mode = None;
    let mut pending: Option<PendingProperty> = None;
    let mut patch = PropertyPatch::default();
    loop {
        let (resolution, event) = reader.read_resolved_event()?;
        match event {
            Event::Start(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_string();
                let parent_is_prop = stack
                    .last()
                    .is_some_and(|(namespace, name)| namespace == "DAV:" && name == "prop");
                if namespace == "DAV:" && name == "set" {
                    mode = Some(PropertyPatchMode::Set);
                } else if namespace == "DAV:" && name == "remove" {
                    mode = Some(PropertyPatchMode::Remove);
                } else if parent_is_prop {
                    pending = Some(PendingProperty {
                        namespace: namespace.clone(),
                        name: name.clone(),
                        value: String::new(),
                        stack_depth: stack.len() + 1,
                        mode: mode
                            .ok_or_else(|| anyhow!("WebDAV property has no set/remove mode"))?,
                    });
                }
                stack.push((namespace, name));
            }
            Event::Empty(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_string();
                let parent_is_prop = stack
                    .last()
                    .is_some_and(|(namespace, name)| namespace == "DAV:" && name == "prop");
                if parent_is_prop {
                    finish_property(
                        &mut patch,
                        PendingProperty {
                            namespace,
                            name,
                            value: String::new(),
                            stack_depth: stack.len() + 1,
                            mode: mode
                                .ok_or_else(|| anyhow!("WebDAV property has no set/remove mode"))?,
                        },
                    );
                }
            }
            Event::Text(text) => {
                if let Some(property) = pending.as_mut() {
                    property.value.push_str(&text.decode()?);
                }
            }
            Event::CData(text) => {
                if let Some(property) = pending.as_mut() {
                    property.value.push_str(&text.decode()?);
                }
            }
            Event::GeneralRef(reference) => {
                if let Some(property) = pending.as_mut() {
                    let character = if let Some(character) = reference.resolve_char_ref()? {
                        character
                    } else {
                        match reference.decode()?.as_ref() {
                            "lt" => '<',
                            "gt" => '>',
                            "amp" => '&',
                            "apos" => '\'',
                            "quot" => '"',
                            _ => return Err(anyhow!("WebDAV property contains an unknown entity")),
                        }
                    };
                    property.value.push(character);
                }
            }
            Event::End(_) => {
                if pending
                    .as_ref()
                    .is_some_and(|property| property.stack_depth == stack.len())
                    && let Some(property) = pending.take()
                {
                    finish_property(&mut patch, property);
                }
                if let Some((namespace, name)) = stack.pop()
                    && namespace == "DAV:"
                    && (name == "set" || name == "remove")
                {
                    mode = None;
                }
            }
            Event::DocType(_) => return Err(anyhow!("WebDAV XML document types are forbidden")),
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
    }
    if !stack.is_empty()
        || pending.is_some()
        || !allow_empty && patch.set.is_empty() && patch.remove.is_empty()
    {
        return Err(anyhow!("WebDAV property update is empty or malformed"));
    }
    Ok(patch)
}

pub(super) fn finish_property(patch: &mut PropertyPatch, property: PendingProperty) {
    match property.mode {
        PropertyPatchMode::Set => {
            patch.remove.retain(|(namespace, name)| {
                namespace != &property.namespace || name != &property.name
            });
            patch.set.retain(|existing| {
                existing.namespace != property.namespace || existing.name != property.name
            });
            patch.set.push(DeadProperty {
                namespace: property.namespace,
                name: property.name,
                value_xml: property.value,
            });
        }
        PropertyPatchMode::Remove => {
            patch.set.retain(|existing| {
                existing.namespace != property.namespace || existing.name != property.name
            });
            if !patch
                .remove
                .iter()
                .any(|(namespace, name)| namespace == &property.namespace && name == &property.name)
            {
                patch.remove.push((property.namespace, property.name));
            }
        }
    }
}

pub(super) fn is_protected_live_property(property: &DeadProperty) -> bool {
    is_protected_property_name(&property.namespace, &property.name)
}

pub(super) fn is_protected_property_name(namespace: &str, name: &str) -> bool {
    is_acl_property(namespace, name)
        || (namespace == "DAV:"
            && matches!(
                name,
                "creationdate"
                    | "getcontentlength"
                    | "getetag"
                    | "getlastmodified"
                    | "lockdiscovery"
                    | "resourcetype"
                    | "supportedlock"
            ))
}

pub(super) fn multistatus_property_response(
    resource: &ResourceId,
    names: Vec<(String, String)>,
) -> Result<Response<Vec<u8>>> {
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>{}</D:href><D:propstat><D:prop>"#,
        escape_xml(&resource.as_uri_path())
    );
    for (namespace, name) in names {
        xml.push_str("<Q:property xmlns:Q=\"");
        xml.push_str(&escape_xml(&namespace));
        xml.push_str("\" name=\"");
        xml.push_str(&escape_xml(&name));
        xml.push_str("\"/>");
    }
    xml.push_str(
        "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>",
    );
    multistatus_response(xml)
}

impl<S: WebDavStore> WebDavService<S> {
    pub(super) fn proppatch(
        &self,
        resource: &ResourceId,
        headers: &Headers,
        body: &[u8],
    ) -> Result<Response<Vec<u8>>> {
        if self.store.metadata(resource)?.is_none() {
            return response(StatusCode::NOT_FOUND, Vec::new());
        }
        if let Some(status) = self.lock_failure_status(resource, headers)? {
            return response(status, Vec::new());
        }
        let patch = parse_property_update(body)?;
        if patch.set.iter().any(is_protected_live_property)
            || patch
                .remove
                .iter()
                .any(|(namespace, name)| is_protected_property_name(namespace, name))
        {
            return response(StatusCode::FORBIDDEN, Vec::new());
        }
        self.store
            .patch_properties(resource, &patch.set, &patch.remove)?;
        multistatus_property_response(resource, patch.names())
    }
}

impl PropertyPatch {
    fn names(&self) -> Vec<(String, String)> {
        self.set
            .iter()
            .map(|property| (property.namespace.clone(), property.name.clone()))
            .chain(self.remove.iter().cloned())
            .collect()
    }
}
