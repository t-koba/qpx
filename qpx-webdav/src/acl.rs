use crate::WebDavRequestContext;
use anyhow::{Result, anyhow};
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use serde::{Deserialize, Serialize};

/// A DAV access-control privilege checked against an [`AclPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DavPrivilege {
    /// Read access to a resource (`DAV:read`).
    Read,
    /// Write access to a resource (`DAV:write`), covering mutation methods.
    Write,
    /// Permission to read a resource's ACL (`DAV:read-acl`).
    ReadAcl,
    /// Permission to replace a resource's ACL (`DAV:write-acl`).
    WriteAcl,
    /// Every privilege; satisfies any required privilege check.
    All,
}

/// Principal an [`Ace`] applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclPrincipal {
    /// Any request, authenticated or not.
    All,
    /// Any authenticated request with a subject.
    Authenticated,
    /// A named subject, group, role, or entitlement matched by href value.
    Href(String),
}

/// One access-control entry: a principal, a grant or deny effect, and the
/// privileges it covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ace {
    /// Principal whose requests this entry matches.
    pub principal: AclPrincipal,
    /// Whether matched privileges are granted (`true`) or denied (`false`).
    pub grant: bool,
    /// Privileges this entry applies to.
    pub privileges: Vec<DavPrivilege>,
}

/// Ordered set of access-control entries evaluated for a WebDAV resource.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclPolicy {
    /// Entries in document order.
    pub entries: Vec<Ace>,
}

impl AclPolicy {
    /// Evaluates the entries for `context`: a matching deny wins over grants,
    /// and a privilege is allowed only when at least one matching entry grants
    /// it directly or through [`DavPrivilege::All`].
    pub fn allows(&self, context: &WebDavRequestContext, required: DavPrivilege) -> bool {
        let mut granted = false;
        for ace in &self.entries {
            if !principal_matches(&ace.principal, context)
                || !ace
                    .privileges
                    .iter()
                    .any(|privilege| *privilege == required || *privilege == DavPrivilege::All)
            {
                continue;
            }
            if !ace.grant {
                return false;
            }
            granted = true;
        }
        granted
    }

    /// Parses a `DAV:acl` XML request body of at most 64 KiB.
    ///
    /// Only `DAV:` elements are accepted; document type and entity
    /// declarations are rejected, and every ACE must carry a principal, a
    /// grant/deny effect, and at least one privilege.
    pub fn parse(xml: &[u8]) -> Result<Self> {
        if xml.len() > 64 * 1024 {
            return Err(anyhow!("WebDAV ACL XML exceeds 64 KiB"));
        }
        let upper = String::from_utf8_lossy(xml).to_ascii_uppercase();
        if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
            return Err(anyhow!("WebDAV ACL entity declarations are forbidden"));
        }
        let mut reader = NsReader::from_reader(xml);
        reader.config_mut().trim_text(true);
        let mut stack = Vec::<String>::new();
        let mut entries = Vec::new();
        let mut principal = None;
        let mut href = None;
        let mut grant = None;
        let mut privileges = Vec::new();
        loop {
            let (resolution, event) = reader.read_resolved_event()?;
            match event {
                Event::Start(element) => {
                    require_dav_namespace(resolution)?;
                    let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                    match name.as_str() {
                        "ace" => {
                            principal = None;
                            href = None;
                            grant = None;
                            privileges.clear();
                        }
                        "all" if stack.last().is_some_and(|name| name == "principal") => {
                            principal = Some(AclPrincipal::All)
                        }
                        "authenticated" if stack.last().is_some_and(|name| name == "principal") => {
                            principal = Some(AclPrincipal::Authenticated)
                        }
                        "grant" => grant = Some(true),
                        "deny" => grant = Some(false),
                        "read" if stack.last().is_some_and(|name| name == "privilege") => {
                            privileges.push(DavPrivilege::Read)
                        }
                        "write" if stack.last().is_some_and(|name| name == "privilege") => {
                            privileges.push(DavPrivilege::Write)
                        }
                        "read-acl" if stack.last().is_some_and(|name| name == "privilege") => {
                            privileges.push(DavPrivilege::ReadAcl)
                        }
                        "write-acl" if stack.last().is_some_and(|name| name == "privilege") => {
                            privileges.push(DavPrivilege::WriteAcl)
                        }
                        "all" if stack.last().is_some_and(|name| name == "privilege") => {
                            privileges.push(DavPrivilege::All)
                        }
                        _ => {}
                    }
                    stack.push(name);
                }
                Event::Empty(element) => {
                    require_dav_namespace(resolution)?;
                    let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                    match name.as_str() {
                        "all" if stack.last().is_some_and(|name| name == "principal") => {
                            principal = Some(AclPrincipal::All)
                        }
                        "authenticated" if stack.last().is_some_and(|name| name == "principal") => {
                            principal = Some(AclPrincipal::Authenticated)
                        }
                        "read" => privileges.push(DavPrivilege::Read),
                        "write" => privileges.push(DavPrivilege::Write),
                        "read-acl" => privileges.push(DavPrivilege::ReadAcl),
                        "write-acl" => privileges.push(DavPrivilege::WriteAcl),
                        "all" => privileges.push(DavPrivilege::All),
                        _ => return Err(anyhow!("unsupported DAV ACL element")),
                    }
                }
                Event::Text(text) => {
                    if stack.last().is_some_and(|name| name == "href") {
                        href = Some(text.decode()?.trim().to_owned());
                    }
                }
                Event::CData(text) => {
                    if stack.last().is_some_and(|name| name == "href") {
                        href = Some(text.decode()?.trim().to_owned());
                    }
                }
                Event::End(element) => {
                    let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                    if name == "principal" && principal.is_none() {
                        principal = href.take().map(AclPrincipal::Href);
                    }
                    if name == "ace" {
                        entries.push(Ace {
                            principal: principal
                                .take()
                                .ok_or_else(|| anyhow!("DAV ACE principal is required"))?,
                            grant: grant
                                .ok_or_else(|| anyhow!("DAV ACE grant or deny is required"))?,
                            privileges: (!privileges.is_empty())
                                .then(|| std::mem::take(&mut privileges))
                                .ok_or_else(|| anyhow!("DAV ACE privilege is required"))?,
                        });
                    }
                    stack.pop();
                }
                Event::DocType(_) => return Err(anyhow!("WebDAV ACL document type is forbidden")),
                Event::Eof => break,
                Event::Decl(_) | Event::PI(_) | Event::Comment(_) | Event::GeneralRef(_) => {}
            }
        }
        if entries.is_empty() || !stack.is_empty() {
            return Err(anyhow!("DAV ACL is empty or malformed"));
        }
        Ok(Self { entries })
    }
}

fn principal_matches(principal: &AclPrincipal, context: &WebDavRequestContext) -> bool {
    match principal {
        AclPrincipal::All => true,
        AclPrincipal::Authenticated => context.subject.is_some(),
        AclPrincipal::Href(value) => {
            context.subject.as_deref() == Some(value)
                || context.groups.iter().any(|item| item == value)
                || context.roles.iter().any(|item| item == value)
                || context.entitlements.iter().any(|item| item == value)
        }
    }
}

fn require_dav_namespace(resolution: ResolveResult<'_>) -> Result<()> {
    match resolution {
        ResolveResult::Bound(namespace) if namespace.as_ref() == b"DAV:" => Ok(()),
        _ => Err(anyhow!("DAV ACL elements must use the DAV: namespace")),
    }
}
