//! Parsing of WebDAV request bodies.

use super::*;

pub(super) enum ReportRequest {
    VersionTree,
    CalendarQuery {
        component: Option<String>,
        start: Option<CalendarInstant>,
        end: Option<CalendarInstant>,
        text_filters: Vec<CalendarTextFilter>,
    },
    FreeBusy {
        start: CalendarInstant,
        end: CalendarInstant,
    },
}

#[derive(Debug)]
pub(super) struct CalendarTextFilter {
    pub(super) property: String,
    pub(super) value: String,
    pub(super) negate: bool,
    pub(super) match_type: CalendarTextMatchType,
}

#[derive(Debug, Default)]
pub(super) enum CalendarTextMatchType {
    Equals,
    StartsWith,
    EndsWith,
    #[default]
    Contains,
}

pub(super) fn parse_report(body: &[u8]) -> Result<ReportRequest> {
    reject_unsafe_xml(body)?;
    if body.is_empty() {
        return Ok(ReportRequest::VersionTree);
    }
    let mut reader = NsReader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut root = None::<(String, String)>;
    let mut component = None;
    let mut start = None;
    let mut end = None;
    let mut text_filters = Vec::new();
    let mut property_filter = None::<String>;
    let mut pending_text_filter = None::<CalendarTextFilter>;
    let mut depth = 0usize;
    loop {
        let (resolution, event) = reader.read_resolved_event()?;
        match event {
            Event::Start(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                if root.is_none() {
                    root = Some((namespace.clone(), name.clone()));
                }
                if namespace == CALDAV_NAMESPACE && name == "comp-filter" {
                    for attribute in element.attributes() {
                        let attribute = attribute?;
                        if attribute.key.local_name().as_ref() == b"name" {
                            let value = attribute
                                .normalized_value(XmlVersion::Implicit1_0)?
                                .into_owned();
                            if value != "VCALENDAR" {
                                component = Some(value);
                            }
                        }
                    }
                }
                if namespace == CALDAV_NAMESPACE && name == "time-range" {
                    for attribute in element.attributes() {
                        let attribute = attribute?;
                        let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
                        match attribute.key.local_name().as_ref() {
                            b"start" => start = Some(parse_datetime(&value)?),
                            b"end" => end = Some(parse_datetime(&value)?),
                            _ => {}
                        }
                    }
                }
                if namespace == CALDAV_NAMESPACE && name == "prop-filter" {
                    property_filter = xml_attribute(&element, b"name")?;
                }
                if namespace == CALDAV_NAMESPACE && name == "text-match" {
                    let property = property_filter
                        .clone()
                        .ok_or_else(|| anyhow!("CalDAV text-match requires a prop-filter"))?;
                    let negate = xml_attribute(&element, b"negate-condition")?
                        .is_some_and(|value| value.eq_ignore_ascii_case("yes"));
                    let match_type = match xml_attribute(&element, b"match-type")?.as_deref() {
                        None | Some("contains") => CalendarTextMatchType::Contains,
                        Some("equals") => CalendarTextMatchType::Equals,
                        Some("starts-with") => CalendarTextMatchType::StartsWith,
                        Some("ends-with") => CalendarTextMatchType::EndsWith,
                        Some(_) => return Err(anyhow!("CalDAV text match type is not supported")),
                    };
                    pending_text_filter = Some(CalendarTextFilter {
                        property,
                        value: String::new(),
                        negate,
                        match_type,
                    });
                }
                depth += 1;
            }
            Event::Empty(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                if root.is_none() {
                    root = Some((namespace.clone(), name.clone()));
                }
                if namespace == CALDAV_NAMESPACE && name == "comp-filter" {
                    for attribute in element.attributes() {
                        let attribute = attribute?;
                        if attribute.key.local_name().as_ref() == b"name" {
                            let value = attribute
                                .normalized_value(XmlVersion::Implicit1_0)?
                                .into_owned();
                            if value != "VCALENDAR" {
                                component = Some(value);
                            }
                        }
                    }
                }
                if namespace == CALDAV_NAMESPACE && name == "time-range" {
                    for attribute in element.attributes() {
                        let attribute = attribute?;
                        let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
                        match attribute.key.local_name().as_ref() {
                            b"start" => start = Some(parse_datetime(&value)?),
                            b"end" => end = Some(parse_datetime(&value)?),
                            _ => {}
                        }
                    }
                }
            }
            Event::Text(text) => {
                if let Some(filter) = pending_text_filter.as_mut() {
                    filter.value.push_str(&text.decode()?);
                }
            }
            Event::CData(text) => {
                if let Some(filter) = pending_text_filter.as_mut() {
                    filter.value.push_str(&text.decode()?);
                }
            }
            Event::End(element) => {
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                if name == "text-match"
                    && let Some(filter) = pending_text_filter.take()
                {
                    text_filters.push(filter);
                }
                if name == "prop-filter" {
                    property_filter = None;
                }
                depth = depth.saturating_sub(1);
            }
            Event::DocType(_) => return Err(anyhow!("CalDAV XML document types are forbidden")),
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) | Event::GeneralRef(_) => {}
        }
    }
    if depth != 0 {
        return Err(anyhow!("CalDAV REPORT XML is malformed"));
    }
    match root
        .as_ref()
        .map(|(namespace, name)| (namespace.as_str(), name.as_str()))
    {
        Some(("DAV:", "version-tree")) => Ok(ReportRequest::VersionTree),
        Some((CALDAV_NAMESPACE, "calendar-query")) => Ok(ReportRequest::CalendarQuery {
            component,
            start,
            end,
            text_filters,
        }),
        Some((CALDAV_NAMESPACE, "free-busy-query")) => {
            let start = start.ok_or_else(|| anyhow!("free-busy-query requires start"))?;
            let end = end.ok_or_else(|| anyhow!("free-busy-query requires end"))?;
            if end <= start {
                return Err(anyhow!("free-busy-query end must follow start"));
            }
            Ok(ReportRequest::FreeBusy { start, end })
        }
        _ => Err(anyhow!("unsupported WebDAV REPORT type")),
    }
}

#[derive(Debug)]
pub(super) struct BasicSearchQuery {
    pub(super) scope: ResourceId,
    pub(super) depth: usize,
    pub(super) predicate: SearchPredicate,
}

#[derive(Debug)]
pub(super) enum SearchPredicate {
    All,
    IsCollection,
    Contains(String),
    PropertyEquals {
        namespace: String,
        name: String,
        value: String,
    },
}

pub(super) fn parse_basic_search(body: &[u8], max_depth: usize) -> Result<BasicSearchQuery> {
    reject_unsafe_xml(body)?;
    let document = std::str::from_utf8(body)?;
    let mut reader = NsReader::from_str(document);
    reader.config_mut().trim_text(true);
    let mut stack = Vec::<(String, String)>::new();
    let mut href = None;
    let mut depth = None;
    let mut literal = None;
    let mut contains = None;
    let mut property = None;
    let mut is_collection = false;
    let mut saw_basicsearch = false;
    let mut saw_where = false;
    let mut operator_count = 0usize;
    loop {
        let (resolution, event) = reader.read_resolved_event()?;
        match event {
            Event::Start(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                if namespace == "DAV:" && name == "basicsearch" {
                    saw_basicsearch = true;
                }
                if namespace == "DAV:" && name == "where" {
                    saw_where = true;
                }
                if namespace == "DAV:" && name == "is-collection" {
                    is_collection = true;
                }
                if stack
                    .last()
                    .is_some_and(|(namespace, name)| namespace == "DAV:" && name == "where")
                {
                    if namespace != "DAV:"
                        || !matches!(name.as_str(), "eq" | "contains" | "is-collection")
                    {
                        return Err(anyhow!("DAV:basicsearch operator is not supported"));
                    }
                    operator_count += 1;
                }
                let parent_is_prop = stack
                    .last()
                    .is_some_and(|(namespace, name)| namespace == "DAV:" && name == "prop");
                if parent_is_prop {
                    property = Some((namespace.clone(), name.clone()));
                }
                stack.push((namespace, name));
            }
            Event::Empty(element) => {
                let namespace = resolved_namespace(resolution)?;
                let name = std::str::from_utf8(element.local_name().as_ref())?.to_owned();
                if namespace == "DAV:" && name == "is-collection" {
                    is_collection = true;
                    if stack
                        .last()
                        .is_some_and(|(namespace, name)| namespace == "DAV:" && name == "where")
                    {
                        operator_count += 1;
                    }
                } else if stack
                    .last()
                    .is_some_and(|(namespace, name)| namespace == "DAV:" && name == "prop")
                {
                    property = Some((namespace, name));
                }
            }
            Event::Text(text) => {
                let value = text.decode()?.trim().to_owned();
                if value.is_empty() {
                    continue;
                }
                match stack.last().map(|(_, name)| name.as_str()) {
                    Some("href") => href = Some(value),
                    Some("depth") => depth = Some(value),
                    Some("literal") => literal = Some(value),
                    Some("contains") => contains = Some(value),
                    _ => {}
                }
            }
            Event::CData(text) => {
                let value = text.decode()?.trim().to_owned();
                if value.is_empty() {
                    continue;
                }
                match stack.last().map(|(_, name)| name.as_str()) {
                    Some("href") => href = Some(value),
                    Some("depth") => depth = Some(value),
                    Some("literal") => literal = Some(value),
                    Some("contains") => contains = Some(value),
                    _ => {}
                }
            }
            Event::End(_) => {
                stack.pop();
            }
            Event::DocType(_) => return Err(anyhow!("WebDAV XML document types are forbidden")),
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) | Event::GeneralRef(_) => {}
        }
    }
    if !saw_basicsearch || !stack.is_empty() {
        return Err(anyhow!("DAV:basicsearch document is malformed"));
    }
    if saw_where && operator_count != 1 {
        return Err(anyhow!(
            "DAV:basicsearch requires exactly one supported where operator"
        ));
    }
    let scope = ResourceId::parse(
        href.as_deref()
            .ok_or_else(|| anyhow!("DAV:basicsearch scope href is required"))?,
    )?;
    let depth = match depth.as_deref() {
        Some("0") => 0,
        Some("1") => 1,
        Some("infinity") | None => max_depth,
        Some(_) => return Err(anyhow!("DAV:basicsearch scope depth is invalid")),
    };
    let predicate = if is_collection {
        SearchPredicate::IsCollection
    } else if let Some(needle) = contains {
        SearchPredicate::Contains(needle)
    } else if let (Some((namespace, name)), Some(value)) = (property, literal) {
        SearchPredicate::PropertyEquals {
            namespace,
            name,
            value,
        }
    } else {
        SearchPredicate::All
    };
    Ok(BasicSearchQuery {
        scope,
        depth,
        predicate,
    })
}
