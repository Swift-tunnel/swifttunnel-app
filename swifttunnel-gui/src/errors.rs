//! Typed application error model with structured conversion from core errors
//! and actionable recovery hints for the UI banner.

use swifttunnel_core::auth::AuthError;
use swifttunnel_core::vpn::{VpnError, user_friendly_error};

/// Action the UI can offer directly inside an error banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    OpenDiagnostics,
    RecoverNetwork,
    RepairDriver,
    RelaunchAsAdmin,
    SignIn,
}

impl RecoveryAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenDiagnostics => "Open Diagnostics",
            Self::RecoverNetwork => "Recover Network",
            Self::RepairDriver => "Install / Repair Driver",
            Self::RelaunchAsAdmin => "Restart as Admin",
            Self::SignIn => "Sign In",
        }
    }
}

/// Cloneable, UI-ready error representation derived from [`AppError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorBanner {
    pub title: String,
    pub detail: String,
    pub hint: String,
    pub recovery: Option<RecoveryAction>,
}

/// Structured application error replacing brittle string-matched IPC errors.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Split-tunnel network driver is not installed or unavailable")]
    DriverNotInstalled,

    #[error("Windows restart required to finish setting up the network driver")]
    DriverRebootRequired,

    #[error("Administrator privileges are required for this action")]
    AdminRequired,

    #[error("Sign-in required to continue")]
    AuthRequired,

    #[error("Windows Firewall or security software blocked the connection")]
    FirewallBlocked,

    #[error("Tunnel is already connected")]
    AlreadyConnected,

    #[error(transparent)]
    Vpn(VpnError),

    #[error("Authentication failed: {0}")]
    Auth(String),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("{0}")]
    Other(String),
}

impl AppError {
    pub fn title(&self) -> &'static str {
        match self {
            Self::DriverNotInstalled => "Network Driver Unavailable",
            Self::DriverRebootRequired => "Restart Required",
            Self::AdminRequired => "Administrator Required",
            Self::AuthRequired => "Sign-In Required",
            Self::FirewallBlocked => "Firewall Blocked Connection",
            Self::AlreadyConnected => "Already Connected",
            Self::Vpn(VpnError::UserBanned(_)) => "Account Restricted",
            Self::Vpn(VpnError::FreeTierLimitReached(_)) => "Allowance Reached",
            Self::Vpn(VpnError::UpdateRequired(_)) => "Update Required",
            Self::Vpn(VpnError::NetworkWorkersStopping) => "Previous Session Stopping",
            Self::Vpn(_) => "Tunnel Error",
            Self::Auth(_) => "Authentication Error",
            Self::Io(_) => "File / System Error",
            Self::Other(_) => "Action Failed",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::Vpn(vpn_err) => user_friendly_error(vpn_err),
            other => other.to_string(),
        }
    }

    pub fn hint(&self) -> &'static str {
        match self {
            Self::DriverNotInstalled => {
                "Open Diagnostics to verify Windows Packet Filter (NDISRD) status or run network recovery."
            }
            Self::DriverRebootRequired => {
                "Restart Windows once to finish driver installation, then reconnect."
            }
            Self::AdminRequired => {
                "Restart SwiftTunnel as Administrator to apply driver or machine-wide changes."
            }
            Self::AuthRequired => "Sign in with your SwiftTunnel account and try again.",
            Self::FirewallBlocked => {
                "Close conflicting VPN software and allow SwiftTunnel through Windows Firewall."
            }
            Self::AlreadyConnected => "Disconnect the active session before starting a new tunnel.",
            Self::Vpn(VpnError::NetworkWorkersStopping) => {
                "Wait a few seconds for the previous session to finish cleaning up, then retry."
            }
            Self::Vpn(VpnError::PacketForwardingFailed(_))
            | Self::Vpn(VpnError::SplitTunnel(_))
            | Self::Vpn(VpnError::SplitTunnelSetupFailed(_))
            | Self::Vpn(VpnError::DriverNotOpen)
            | Self::Vpn(VpnError::DriverNotInitialized) => {
                "Run Recover stale network state in Diagnostics, then try connecting again."
            }
            Self::Vpn(VpnError::UserBanned(_)) => {
                "Contact SwiftTunnel support if you believe this restriction is in error."
            }
            Self::Vpn(VpnError::FreeTierLimitReached(_)) => {
                "Wait for your allowance window to reset or upgrade your plan."
            }
            Self::Vpn(VpnError::UpdateRequired(_)) => {
                "Download the latest SwiftTunnel release to continue connecting."
            }
            Self::Vpn(_) => "Check your internet connection and retry.",
            Self::Auth(_) => "Retry browser sign-in or check your network connection.",
            Self::Io(_) => "Verify disk space and permissions in your user folder.",
            Self::Other(_) => "Review Diagnostics if the issue persists.",
        }
    }

    pub fn recovery_action(&self) -> Option<RecoveryAction> {
        match self {
            Self::DriverNotInstalled => Some(RecoveryAction::RepairDriver),
            Self::AdminRequired => Some(RecoveryAction::RelaunchAsAdmin),
            Self::FirewallBlocked => Some(RecoveryAction::OpenDiagnostics),
            Self::AuthRequired => Some(RecoveryAction::SignIn),
            Self::Vpn(VpnError::PacketForwardingFailed(_))
            | Self::Vpn(VpnError::SplitTunnel(_))
            | Self::Vpn(VpnError::SplitTunnelSetupFailed(_))
            | Self::Vpn(VpnError::DriverNotOpen)
            | Self::Vpn(VpnError::DriverNotInitialized) => Some(RecoveryAction::RecoverNetwork),
            _ => None,
        }
    }

    pub fn to_banner(&self) -> ErrorBanner {
        ErrorBanner {
            title: self.title().to_string(),
            detail: self.detail(),
            hint: self.hint().to_string(),
            recovery: self.recovery_action(),
        }
    }
}

impl From<VpnError> for AppError {
    fn from(err: VpnError) -> Self {
        match err {
            VpnError::SplitTunnelNotAvailable => Self::DriverNotInstalled,
            VpnError::NotAuthenticated | VpnError::SessionExpired => Self::AuthRequired,
            VpnError::Io(ref io_err) if io_err.raw_os_error() == Some(10013) => {
                Self::FirewallBlocked
            }
            VpnError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied => {
                Self::AdminRequired
            }
            VpnError::SplitTunnelSetupFailed(ref msg)
                if swifttunnel_core::vpn::error_messages::driver_reboot_pending(msg) =>
            {
                Self::DriverRebootRequired
            }
            other => Self::Vpn(other),
        }
    }
}

impl From<AuthError> for AppError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::NotAuthenticated | AuthError::RefreshTokenInvalid => Self::AuthRequired,
            other => Self::Auth(other.to_string()),
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            Self::AdminRequired
        } else {
            Self::Io(err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_vpn_driver_unavailable_to_driver_not_installed() {
        let app_err = AppError::from(VpnError::SplitTunnelNotAvailable);
        assert!(matches!(app_err, AppError::DriverNotInstalled));
        assert_eq!(
            app_err.recovery_action(),
            Some(RecoveryAction::RepairDriver)
        );
    }

    #[test]
    fn maps_vpn_auth_errors_to_auth_required() {
        assert!(matches!(
            AppError::from(VpnError::NotAuthenticated),
            AppError::AuthRequired
        ));
        assert!(matches!(
            AppError::from(VpnError::SessionExpired),
            AppError::AuthRequired
        ));
        let banner = AppError::AuthRequired.to_banner();
        assert_eq!(banner.recovery, Some(RecoveryAction::SignIn));
        assert!(!banner.hint.is_empty());
    }

    #[test]
    fn maps_winsock_wsaeacces_to_firewall_blocked() {
        let io_err = std::io::Error::from_raw_os_error(10013);
        let app_err = AppError::from(VpnError::Io(io_err));
        assert!(matches!(app_err, AppError::FirewallBlocked));
        assert_eq!(
            app_err.recovery_action(),
            Some(RecoveryAction::OpenDiagnostics)
        );
    }

    #[test]
    fn maps_permission_denied_io_error_to_admin_required() {
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let app_err = AppError::from(VpnError::Io(io_err));
        assert!(matches!(app_err, AppError::AdminRequired));
        assert_eq!(app_err.title(), "Administrator Required");
        assert_eq!(
            app_err.recovery_action(),
            Some(RecoveryAction::RelaunchAsAdmin)
        );
    }

    #[test]
    fn maps_auth_error_refresh_invalid_to_auth_required() {
        let app_err = AppError::from(AuthError::RefreshTokenInvalid);
        assert!(matches!(app_err, AppError::AuthRequired));
    }

    #[test]
    fn preserves_other_vpn_errors_with_recovery_hints() {
        let app_err = AppError::from(VpnError::PacketForwardingFailed("drop".into()));
        assert!(matches!(
            app_err,
            AppError::Vpn(VpnError::PacketForwardingFailed(_))
        ));
        let banner = app_err.to_banner();
        assert_eq!(banner.recovery, Some(RecoveryAction::RecoverNetwork));
        assert!(!banner.detail.is_empty());
    }
}
