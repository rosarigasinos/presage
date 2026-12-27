/// Whether to trust or reject new identities
#[derive(Debug, Clone)]
pub enum OnNewIdentity {
    Reject,
    Trust,
    /// Trust a changed identity when receiving, but not when sending: the new key is
    /// saved and the send is refused before anything is encrypted (libsignal answers
    /// `UntrustedIdentity`). The next send trusts the saved key, so the app decides
    /// in between whether to send again (Signal Desktop's behaviour).
    TrustReceivingOnly,
}
