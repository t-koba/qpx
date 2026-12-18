#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SidecarControl {
    #[default]
    Running,
    Stop,
    ExportForUpgrade,
}

/// Why the TCP acceptors are being stopped.
///
/// A stream the kernel already handed us must not be dropped on a binary
/// upgrade: the upgraded child inherits the listeners but can never receive
/// that stream, so dropping it would reset a request. A plain stop is
/// different: the acceptor must not outlive it, even when every connection
/// permit is held by a long-lived connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TcpShutdown {
    #[default]
    Running,
    /// Stop now; an accepted stream that still needs capacity is dropped.
    Stop,
    /// Stop accepting for a binary upgrade; an accepted stream is served.
    DrainForUpgrade,
}

impl TcpShutdown {
    pub(crate) fn should_stop(self) -> bool {
        !matches!(self, Self::Running)
    }

    pub(crate) fn drains_accepted(self) -> bool {
        matches!(self, Self::DrainForUpgrade)
    }
}

impl SidecarControl {
    pub(crate) fn should_stop(self) -> bool {
        !matches!(self, Self::Running)
    }

    #[cfg(feature = "http3")]
    pub(crate) fn should_export(self) -> bool {
        matches!(self, Self::ExportForUpgrade)
    }
}
