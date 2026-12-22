//! REPORT handling: DeltaV reports and CalDAV calendar queries.

use super::parse::{CalendarTextFilter, CalendarTextMatchType, ReportRequest, parse_report};
use super::*;

pub(super) fn is_calendar_content_type(content_type: Option<&str>) -> bool {
    content_type
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/calendar"))
}

pub(super) fn calendar_text_filter_matches(body: &[u8], filter: &CalendarTextFilter) -> bool {
    let text = String::from_utf8_lossy(body).replace("\r\n", "\n");
    let mut unfolded = Vec::<String>::new();
    for line in text.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded.is_empty() {
            unfolded.last_mut().unwrap().push_str(&line[1..]);
        } else {
            unfolded.push(line.to_owned());
        }
    }
    let expected = filter.value.to_lowercase();
    let matched = unfolded.iter().any(|line| {
        let Some((name_and_parameters, value)) = line.split_once(':') else {
            return false;
        };
        let name = name_and_parameters
            .split(';')
            .next()
            .unwrap_or(name_and_parameters);
        if !name.eq_ignore_ascii_case(&filter.property) {
            return false;
        }
        let actual = value.to_lowercase();
        match filter.match_type {
            CalendarTextMatchType::Equals => actual == expected,
            CalendarTextMatchType::StartsWith => actual.starts_with(&expected),
            CalendarTextMatchType::EndsWith => actual.ends_with(&expected),
            CalendarTextMatchType::Contains => actual.contains(&expected),
        }
    });
    matched != filter.negate
}

impl<S: WebDavStore> WebDavService<S> {
    pub(super) fn report(
        &self,
        context: &WebDavRequestContext,
        resource: &ResourceId,
        body: &[u8],
    ) -> Result<Response<Vec<u8>>> {
        match parse_report(body)? {
            ReportRequest::VersionTree => self.version_report(resource),
            ReportRequest::CalendarQuery {
                component,
                start,
                end,
                text_filters,
            } => self.calendar_query(
                context,
                resource,
                component.as_deref(),
                start,
                end,
                &text_filters,
            ),
            ReportRequest::FreeBusy { start, end } => self.free_busy(context, resource, start, end),
        }
    }
    pub(super) fn calendar_query(
        &self,
        context: &WebDavRequestContext,
        collection: &ResourceId,
        component: Option<&str>,
        start: Option<CalendarInstant>,
        end: Option<CalendarInstant>,
        text_filters: &[CalendarTextFilter],
    ) -> Result<Response<Vec<u8>>> {
        if !self.is_calendar_collection(collection)? {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        let mut matches = Vec::new();
        for child in self.store.children(collection)? {
            let Some(metadata) = self.store.metadata(&child)? else {
                continue;
            };
            if !self.member_readable(context, &child)? {
                continue;
            }
            if metadata.is_collection || !is_calendar_content_type(metadata.content_type.as_deref())
            {
                continue;
            }
            let objects = validate_calendar(&self.store.read(&child)?)?;
            let body = self.store.read(&child)?;
            if objects.iter().any(|object| {
                component.is_none_or(|name| object.component == name)
                    && start.is_none_or(|lower| object.end >= lower)
                    && end.is_none_or(|upper| object.start < upper)
            }) && text_filters
                .iter()
                .all(|filter| calendar_text_filter_matches(&body, filter))
            {
                matches.push(child);
            }
        }
        if matches.len() > self.max_multistatus_entries {
            return response(StatusCode::INSUFFICIENT_STORAGE, Vec::new());
        }
        self.calendar_multistatus(matches)
    }
    pub(super) fn calendar_multistatus(
        &self,
        resources: impl IntoIterator<Item = ResourceId>,
    ) -> Result<Response<Vec<u8>>> {
        let mut xml = String::from(
            r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">"#,
        );
        for resource in resources {
            let resolved = self.store.resolve_binding(&resource)?;
            let Some(metadata) = self.store.metadata(&resolved)? else {
                continue;
            };
            if metadata.is_collection || !is_calendar_content_type(metadata.content_type.as_deref())
            {
                continue;
            }
            let body = self.store.read(&resolved)?;
            let calendar = std::str::from_utf8(&body)
                .map_err(|_| anyhow!("stored calendar resource is not UTF-8"))?;
            xml.push_str("<D:response><D:href>");
            xml.push_str(&escape_xml(&resource.as_uri_path()));
            xml.push_str("</D:href><D:propstat><D:prop><D:getetag>");
            xml.push_str(&escape_xml(&metadata.etag));
            xml.push_str(
                "</D:getetag><C:calendar-data content-type=\"text/calendar\" version=\"2.0\">",
            );
            xml.push_str(&escape_xml(calendar));
            xml.push_str("</C:calendar-data></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
        }
        xml.push_str("</D:multistatus>");
        multistatus_response(xml)
    }
    pub(super) fn free_busy(
        &self,
        context: &WebDavRequestContext,
        collection: &ResourceId,
        start: CalendarInstant,
        end: CalendarInstant,
    ) -> Result<Response<Vec<u8>>> {
        if !self.is_calendar_collection(collection)? {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        let mut periods = Vec::new();
        for child in self.store.children(collection)? {
            let Some(metadata) = self.store.metadata(&child)? else {
                continue;
            };
            if !self.member_readable(context, &child)? {
                continue;
            }
            if metadata.is_collection || !is_calendar_content_type(metadata.content_type.as_deref())
            {
                continue;
            }
            for object in validate_calendar(&self.store.read(&child)?)? {
                if object.component == "VEVENT" && object.end >= start && object.start < end {
                    periods.push(format!(
                        "{}/{}",
                        format_datetime(object.start),
                        format_datetime(object.end)
                    ));
                }
            }
        }
        periods.sort();
        let body = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VFREEBUSY\r\nFREEBUSY:{}\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            periods.join(",")
        );
        response_with_header(
            StatusCode::OK,
            body.into_bytes(),
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/calendar; charset=utf-8"),
        )
    }
    /// A member is listed only when the requester may read it, matching
    /// PROPFIND and SEARCH disclosure.
    fn member_readable(
        &self,
        context: &WebDavRequestContext,
        resource: &ResourceId,
    ) -> Result<bool> {
        let resolved = self.store.resolve_binding(resource)?;
        let properties = self.store.properties(&resolved)?;
        self.acl_allows_properties(context, &Method::GET, &resolved, &properties)
    }
    pub(super) fn is_calendar_collection(&self, resource: &ResourceId) -> Result<bool> {
        Ok(self.store.properties(resource)?.iter().any(|property| {
            property.namespace == CALDAV_NAMESPACE && property.name == CALENDAR_MARKER
        }))
    }
}
