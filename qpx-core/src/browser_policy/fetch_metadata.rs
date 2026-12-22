use super::*;

/// Fetch Metadata's `Sec-Fetch-Site` value.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum FetchSite {
    /// The request's origin is the same as the target origin.
    SameOrigin,
    /// The request is same-site but cross-origin.
    SameSite,
    /// The request is cross-site.
    CrossSite,
    /// The user agent has no origin context.
    None,
}

impl fmt::Display for FetchSite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SameOrigin => "same-origin",
            Self::SameSite => "same-site",
            Self::CrossSite => "cross-site",
            Self::None => "none",
        })
    }
}

impl FromStr for FetchSite {
    type Err = BrowserPolicyError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "same-origin" => Ok(Self::SameOrigin),
            "same-site" => Ok(Self::SameSite),
            "cross-site" => Ok(Self::CrossSite),
            "none" => Ok(Self::None),
            _ => Err(invalid(SEC_FETCH_SITE, "unknown value")),
        }
    }
}

/// Fetch Metadata's `Sec-Fetch-Mode` value.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum FetchMode {
    /// A top-level navigation request.
    Navigate,
    /// A same-origin fetch.
    SameOrigin,
    /// A CORS-enabled fetch.
    Cors,
    /// A no-CORS fetch.
    NoCors,
    /// A WebSocket handshake.
    WebSocket,
}

impl fmt::Display for FetchMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Navigate => "navigate",
            Self::SameOrigin => "same-origin",
            Self::Cors => "cors",
            Self::NoCors => "no-cors",
            Self::WebSocket => "websocket",
        })
    }
}

impl FromStr for FetchMode {
    type Err = BrowserPolicyError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "navigate" => Ok(Self::Navigate),
            "same-origin" => Ok(Self::SameOrigin),
            "cors" => Ok(Self::Cors),
            "no-cors" => Ok(Self::NoCors),
            "websocket" => Ok(Self::WebSocket),
            _ => Err(invalid(SEC_FETCH_MODE, "unknown value")),
        }
    }
}

/// Fetch Metadata's `Sec-Fetch-Dest` value.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum FetchDestination {
    /// Audio resource.
    Audio,
    /// Audio worklet resource.
    #[serde(rename = "audioworklet")]
    AudioWorklet,
    /// Beacon request.
    Beacon,
    /// Content Security Policy report.
    Csp,
    /// Document resource.
    Document,
    /// Embedded resource.
    Embed,
    /// Empty destination, used by programmatic fetches.
    Empty,
    /// Font resource.
    Font,
    /// Frame resource.
    Frame,
    /// Iframe resource.
    Iframe,
    /// Image resource.
    Image,
    /// JSON resource.
    Json,
    /// Manifest resource.
    Manifest,
    /// Object resource.
    Object,
    /// Paint worklet resource.
    #[serde(rename = "paintworklet")]
    PaintWorklet,
    /// Report upload.
    Report,
    /// Script resource.
    Script,
    /// Service worker resource.
    #[serde(rename = "serviceworker")]
    ServiceWorker,
    /// Shared worker resource.
    #[serde(rename = "sharedworker")]
    SharedWorker,
    /// Style resource.
    Style,
    /// Text resource.
    Text,
    /// Track resource.
    Track,
    /// Video resource.
    Video,
    /// Web Identity resource.
    #[serde(rename = "webidentity")]
    WebIdentity,
    /// Worker resource.
    Worker,
    /// XSLT resource.
    Xslt,
}

impl fmt::Display for FetchDestination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Audio => "audio",
            Self::AudioWorklet => "audioworklet",
            Self::Beacon => "beacon",
            Self::Csp => "csp",
            Self::Document => "document",
            Self::Embed => "embed",
            Self::Empty => "empty",
            Self::Font => "font",
            Self::Frame => "frame",
            Self::Iframe => "iframe",
            Self::Image => "image",
            Self::Json => "json",
            Self::Manifest => "manifest",
            Self::Object => "object",
            Self::PaintWorklet => "paintworklet",
            Self::Report => "report",
            Self::Script => "script",
            Self::ServiceWorker => "serviceworker",
            Self::SharedWorker => "sharedworker",
            Self::Style => "style",
            Self::Text => "text",
            Self::Track => "track",
            Self::Video => "video",
            Self::WebIdentity => "webidentity",
            Self::Worker => "worker",
            Self::Xslt => "xslt",
        })
    }
}

impl FromStr for FetchDestination {
    type Err = BrowserPolicyError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "audio" => Ok(Self::Audio),
            "audioworklet" => Ok(Self::AudioWorklet),
            "beacon" => Ok(Self::Beacon),
            "csp" => Ok(Self::Csp),
            "document" => Ok(Self::Document),
            "embed" => Ok(Self::Embed),
            "empty" => Ok(Self::Empty),
            "font" => Ok(Self::Font),
            "frame" => Ok(Self::Frame),
            "iframe" => Ok(Self::Iframe),
            "image" => Ok(Self::Image),
            "json" => Ok(Self::Json),
            "manifest" => Ok(Self::Manifest),
            "object" => Ok(Self::Object),
            "paintworklet" => Ok(Self::PaintWorklet),
            "report" => Ok(Self::Report),
            "script" => Ok(Self::Script),
            "serviceworker" => Ok(Self::ServiceWorker),
            "sharedworker" => Ok(Self::SharedWorker),
            "style" => Ok(Self::Style),
            "text" => Ok(Self::Text),
            "track" => Ok(Self::Track),
            "video" => Ok(Self::Video),
            "webidentity" => Ok(Self::WebIdentity),
            "worker" => Ok(Self::Worker),
            "xslt" => Ok(Self::Xslt),
            _ => Err(invalid(SEC_FETCH_DEST, "unknown value")),
        }
    }
}

/// The parsed Fetch Metadata fields from one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchMetadataRequest {
    site: Option<FetchSite>,
    mode: Option<FetchMode>,
    destination: Option<FetchDestination>,
    user_activation: bool,
}

impl FetchMetadataRequest {
    /// Parses all Fetch Metadata fields in `headers` with singleton semantics.
    pub fn parse(headers: &crate::http_message::Headers) -> Result<Option<Self>> {
        let site = parse_single_header(headers, SEC_FETCH_SITE)?
            .map(str::parse)
            .transpose()?;
        let mode = parse_single_header(headers, SEC_FETCH_MODE)?
            .map(str::parse)
            .transpose()?;
        let destination = parse_single_header(headers, SEC_FETCH_DEST)?
            .map(str::parse)
            .transpose()?;
        let user_activation = match parse_single_header(headers, SEC_FETCH_USER)? {
            Some("?1") => true,
            Some(_) => return Err(invalid(SEC_FETCH_USER, "only ?1 is valid")),
            None => false,
        };
        if site.is_none() && mode.is_none() && destination.is_none() && !user_activation {
            return Ok(None);
        }
        Ok(Some(Self {
            site,
            mode,
            destination,
            user_activation,
        }))
    }

    /// Returns the parsed `Sec-Fetch-Site` value, if present.
    pub fn site(&self) -> Option<FetchSite> {
        self.site
    }

    /// Returns the parsed `Sec-Fetch-Mode` value, if present.
    pub fn mode(&self) -> Option<FetchMode> {
        self.mode
    }

    /// Returns the parsed `Sec-Fetch-Dest` value, if present.
    pub fn destination(&self) -> Option<FetchDestination> {
        self.destination
    }

    /// Reports whether `Sec-Fetch-User: ?1` was present.
    pub fn user_activation(&self) -> bool {
        self.user_activation
    }
}

/// Raw, typed configuration for Fetch Metadata enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FetchMetadataPolicyConfig {
    /// Sites accepted by the policy.  This list must not be empty.
    pub allowed_sites: Vec<FetchSite>,
    /// Accepted modes.  An empty list means all known modes.
    #[serde(default)]
    pub allowed_modes: Vec<FetchMode>,
    /// Accepted destinations.  An empty list means all known destinations.
    #[serde(default)]
    pub allowed_destinations: Vec<FetchDestination>,
    /// Whether requests without any Fetch Metadata fields are accepted.
    #[serde(default)]
    pub allow_missing: bool,
    /// Whether navigations must carry `Sec-Fetch-User: ?1`.
    #[serde(default)]
    pub require_user_activation_for_navigation: bool,
}

/// A compiled Fetch Metadata enforcement policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchMetadataPolicy {
    allowed_sites: BTreeSet<FetchSite>,
    allowed_modes: Option<BTreeSet<FetchMode>>,
    allowed_destinations: Option<BTreeSet<FetchDestination>>,
    allow_missing: bool,
    require_user_activation_for_navigation: bool,
}

/// The result of evaluating one request against Fetch Metadata policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchMetadataDecision {
    /// The request satisfies the policy.
    Allowed,
    /// No Fetch Metadata was supplied and missing metadata is not accepted.
    Missing,
    /// Some, but not all, required Fetch Metadata fields were supplied.
    Incomplete,
    /// The request's site is not allowed.
    Site,
    /// The request's mode is not allowed.
    Mode,
    /// The request's destination is not allowed.
    Destination,
    /// The navigation did not carry a user activation token.
    UserActivation,
}

impl FetchMetadataPolicy {
    /// Compiles and validates Fetch Metadata policy configuration.
    pub fn compile(config: &FetchMetadataPolicyConfig) -> Result<Self> {
        let allowed_sites = canonical_set(config.allowed_sites.iter().copied(), "allowed_sites")?;
        if allowed_sites.is_empty() {
            return Err(invalid("fetch_metadata.allowed_sites", "must not be empty"));
        }
        let allowed_modes = if config.allowed_modes.is_empty() {
            None
        } else {
            Some(canonical_set(
                config.allowed_modes.iter().copied(),
                "allowed_modes",
            )?)
        };
        let allowed_destinations = if config.allowed_destinations.is_empty() {
            None
        } else {
            Some(canonical_set(
                config.allowed_destinations.iter().copied(),
                "allowed_destinations",
            )?)
        };
        Ok(Self {
            allowed_sites,
            allowed_modes,
            allowed_destinations,
            allow_missing: config.allow_missing,
            require_user_activation_for_navigation: config.require_user_activation_for_navigation,
        })
    }

    /// Evaluates a parsed request, or `None` when no Fetch Metadata exists.
    pub fn evaluate(&self, request: Option<&FetchMetadataRequest>) -> FetchMetadataDecision {
        let Some(request) = request else {
            return if self.allow_missing {
                FetchMetadataDecision::Allowed
            } else {
                FetchMetadataDecision::Missing
            };
        };
        let (Some(site), Some(mode), Some(destination)) =
            (request.site, request.mode, request.destination)
        else {
            return FetchMetadataDecision::Incomplete;
        };
        if !self.allowed_sites.contains(&site) {
            return FetchMetadataDecision::Site;
        }
        if self
            .allowed_modes
            .as_ref()
            .is_some_and(|values| !values.contains(&mode))
        {
            return FetchMetadataDecision::Mode;
        }
        if self
            .allowed_destinations
            .as_ref()
            .is_some_and(|values| !values.contains(&destination))
        {
            return FetchMetadataDecision::Destination;
        }
        if self.require_user_activation_for_navigation
            && mode == FetchMode::Navigate
            && !request.user_activation
        {
            return FetchMetadataDecision::UserActivation;
        }
        FetchMetadataDecision::Allowed
    }

    /// Parses and evaluates Fetch Metadata fields from one request header map.
    pub fn evaluate_headers(
        &self,
        headers: &crate::http_message::Headers,
    ) -> Result<FetchMetadataDecision> {
        let request = FetchMetadataRequest::parse(headers)?;
        Ok(self.evaluate(request.as_ref()))
    }

    /// Adds the Fetch Metadata fields that can affect this decision to `Vary`.
    pub fn apply_response_vary(&self, headers: &mut impl OrdinaryHeaderMut) {
        append_vary(headers, SEC_FETCH_SITE);
        append_vary(headers, SEC_FETCH_MODE);
        append_vary(headers, SEC_FETCH_DEST);
        if self.require_user_activation_for_navigation {
            append_vary(headers, SEC_FETCH_USER);
        }
    }
}
