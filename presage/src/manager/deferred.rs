//! Lunfa patch: a protocol store that holds a decrypt's writes until its message is saved.
//!
//! Decrypting a message moves its session on (and uses up a one-time prekey, may save
//! an identity or a sender key) at once. If the process stops after that but before the
//! message is saved, the server, which has not had its acknowledgement, sends the
//! envelope again, and the copy can't be decrypted: the message is lost. So the receive
//! loop decrypts through a [`Deferred`] store, which keeps those writes in memory (and
//! answers reads from them), saves the message, writes them, and only then acknowledges
//! the envelope. It holds the account's session lock from the decrypt to the writes, so
//! nothing else can load the session in between (see `SessionStoreExt::session_lock`).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::lock::OwnedMutexGuard;
use libsignal_service::prelude::{SessionStoreExt, Uuid};
use libsignal_service::protocol::{
    DeviceId, Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore,
    ProtocolAddress, ProtocolStore, PublicKey, SenderKeyRecord, SenderKeyStore, ServiceId,
    SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord,
    SignedPreKeyStore,
};
use libsignal_service::session_store::SessionLock;
use tracing::error;

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// A write a decrypt made, kept until [`Deferred::write`].
enum Write {
    Session(ProtocolAddress, SessionRecord),
    RemovePreKey(PreKeyId),
    KyberUsed(KyberPreKeyId, SignedPreKeyId, PublicKey),
    Identity(ProtocolAddress, IdentityKey),
    SenderKey(ProtocolAddress, Uuid, SenderKeyRecord),
}

/// `inner`, with the writes a decrypt makes kept back until [`Deferred::write`]. Clones
/// share the kept writes.
#[derive(Clone)]
pub(crate) struct Deferred<S> {
    inner: S,
    kept: Arc<Mutex<Vec<Write>>>,
}

/// The account's session lock, held from a decrypt until its writes are made.
pub(crate) struct Held {
    _lock: Option<OwnedMutexGuard<()>>,
}

impl<S: SessionStoreExt> Deferred<S> {
    /// A store over `inner`, and its account's session lock, taken.
    pub(crate) async fn take(inner: S) -> (Self, Held) {
        let held = match inner.session_lock() {
            Some(lock) => Some(lock.lock_owned().await),
            None => None,
        };
        let store = Self {
            inner,
            kept: Arc::default(),
        };
        (store, Held { _lock: held })
    }
}

impl<S> Deferred<S>
where
    S: SessionStore + PreKeyStore + KyberPreKeyStore + IdentityKeyStore + SenderKeyStore + Clone,
{
    /// Makes the kept writes, in order, then lets the session lock go. A write that fails
    /// is logged: the message is saved by now, and the others still go.
    pub(crate) async fn write(self, held: Held) {
        let kept = std::mem::take(&mut *self.kept.lock().expect("kept writes"));
        let mut inner = self.inner;
        for write in kept {
            let written = match write {
                Write::Session(address, record) => inner.store_session(&address, &record).await,
                Write::RemovePreKey(id) => inner.remove_pre_key(id).await,
                Write::KyberUsed(id, signed, base_key) => {
                    inner.mark_kyber_pre_key_used(id, signed, &base_key).await
                }
                Write::Identity(address, identity) => {
                    inner.save_identity(&address, &identity).await.map(|_| ())
                }
                Write::SenderKey(sender, id, record) => {
                    inner.store_sender_key(&sender, id, &record).await
                }
            };
            if let Err(error) = written {
                error!(%error, "could not write what decrypting a message changed");
            }
        }
        drop(held);
    }

    fn kept<T>(&self, find: impl Fn(&Write) -> Option<T>) -> Option<T> {
        self.kept
            .lock()
            .expect("kept writes")
            .iter()
            .rev()
            .find_map(find)
    }

    fn keep(&self, write: Write) {
        self.kept.lock().expect("kept writes").push(write);
    }
}

#[async_trait(?Send)]
impl<S> SessionStore for Deferred<S>
where
    S: SessionStore + PreKeyStore + KyberPreKeyStore + IdentityKeyStore + SenderKeyStore + Clone,
{
    async fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        let kept = self.kept(|write| match write {
            Write::Session(at, record) if at == address => Some(record.clone()),
            _ => None,
        });
        match kept {
            Some(record) => Ok(Some(record)),
            None => self.inner.load_session(address).await,
        }
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<()> {
        self.keep(Write::Session(address.clone(), record.clone()));
        Ok(())
    }
}

#[async_trait(?Send)]
impl<S> SessionStoreExt for Deferred<S>
where
    S: SessionStoreExt + PreKeyStore + KyberPreKeyStore + IdentityKeyStore + SenderKeyStore + Clone,
{
    /// None: the receive loop already holds the account's lock (see [`Deferred::take`]),
    /// and the cipher taking it again would wait forever.
    fn session_lock(&self) -> Option<SessionLock> {
        None
    }

    async fn get_sub_device_sessions(&self, name: &ServiceId) -> Result<Vec<DeviceId>> {
        self.inner.get_sub_device_sessions(name).await
    }

    async fn delete_session(&self, address: &ProtocolAddress) -> Result<()> {
        self.inner.delete_session(address).await
    }

    async fn delete_all_sessions(&self, address: &ServiceId) -> Result<usize> {
        self.inner.delete_all_sessions(address).await
    }
}

#[async_trait(?Send)]
impl<S> IdentityKeyStore for Deferred<S>
where
    S: SessionStore + PreKeyStore + KyberPreKeyStore + IdentityKeyStore + SenderKeyStore + Clone,
{
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        self.inner.get_identity_key_pair().await
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        self.inner.get_local_registration_id().await
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        let before = self.get_identity(address).await?;
        self.keep(Write::Identity(address.clone(), *identity));
        Ok(match before {
            Some(before) if before != *identity => IdentityChange::ReplacedExisting,
            _ => IdentityChange::NewOrUnchanged,
        })
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool> {
        let kept = self.kept(|write| match write {
            Write::Identity(at, key) if at == address => Some(*key),
            _ => None,
        });
        match kept {
            Some(key) if key == *identity => Ok(true),
            _ => {
                self.inner
                    .is_trusted_identity(address, identity, direction)
                    .await
            }
        }
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        let kept = self.kept(|write| match write {
            Write::Identity(at, key) if at == address => Some(*key),
            _ => None,
        });
        match kept {
            Some(key) => Ok(Some(key)),
            None => self.inner.get_identity(address).await,
        }
    }
}

#[async_trait(?Send)]
impl<S> PreKeyStore for Deferred<S>
where
    S: SessionStore + PreKeyStore + KyberPreKeyStore + IdentityKeyStore + SenderKeyStore + Clone,
{
    async fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord> {
        if self
            .kept(|write| matches!(write, Write::RemovePreKey(gone) if *gone == id).then_some(()))
            .is_some()
        {
            return Err(SignalProtocolError::InvalidPreKeyId);
        }
        self.inner.get_pre_key(id).await
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> Result<()> {
        self.inner.save_pre_key(id, record).await
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> Result<()> {
        self.keep(Write::RemovePreKey(id));
        Ok(())
    }
}

#[async_trait(?Send)]
impl<S> SignedPreKeyStore for Deferred<S>
where
    S: SignedPreKeyStore + Clone,
{
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Result<SignedPreKeyRecord> {
        self.inner.get_signed_pre_key(id).await
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        self.inner.save_signed_pre_key(id, record).await
    }
}

#[async_trait(?Send)]
impl<S> KyberPreKeyStore for Deferred<S>
where
    S: SessionStore + PreKeyStore + KyberPreKeyStore + IdentityKeyStore + SenderKeyStore + Clone,
{
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        self.inner.get_kyber_pre_key(id).await
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        self.inner.save_kyber_pre_key(id, record).await
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        signed: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<()> {
        self.keep(Write::KyberUsed(id, signed, *base_key));
        Ok(())
    }
}

impl<S> ProtocolStore for Deferred<S> where S: ProtocolStore + SenderKeyStore + Clone {}

#[async_trait(?Send)]
impl<S> SenderKeyStore for Deferred<S>
where
    S: SessionStore + PreKeyStore + KyberPreKeyStore + IdentityKeyStore + SenderKeyStore + Clone,
{
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<()> {
        self.keep(Write::SenderKey(sender.clone(), id, record.clone()));
        Ok(())
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        id: Uuid,
    ) -> Result<Option<SenderKeyRecord>> {
        let kept = self.kept(|write| match write {
            Write::SenderKey(at, key_id, record) if at == sender && *key_id == id => {
                Some(record.clone())
            }
            _ => None,
        });
        match kept {
            Some(record) => Ok(Some(record)),
            None => self.inner.load_sender_key(sender, id).await,
        }
    }
}
